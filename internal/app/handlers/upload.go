package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"drivestash/internal/app/config"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
)

const (
	// uploadIdleTimeout bounds a stall while receiving the multipart body;
	// steady progress resets it (idle-progress deadline, not a total cap).
	uploadIdleTimeout = 2 * time.Minute
	// uploadDriveIdleTimeout bounds a stall in the server->Drive leg (no
	// chunk read from the staging file for this long cancels the upload).
	uploadDriveIdleTimeout = 5 * time.Minute
	// reserveChunkBytes is the quota-reservation increment for uploads
	// without a declared Content-Length (chunked transfer encoding).
	reserveChunkBytes = 8 << 20
	// Multipart shape caps: one file plus a handful of small fields.
	maxMultipartParts  = 20
	maxMultipartFields = 10
	maxFieldBytes      = 4096
	// Bounded drains for rejected/extra parts and the post-response
	// tail. The budgets are deliberately short: the response is
	// already written, so draining only helps a client that is
	// nearly done sending finish cleanly — a client with megabytes
	// still to send gets its connection closed instead of pinning
	// the handler (the upload semaphore slot is released before the
	// drain either way, see drainRest).
	drainRestMaxParts = 16
	// drainIdleTimeout bounds a stall between drain chunks: a client that
	// stopped sending after seeing the response must not hold the handler
	// for the full drainRestTimeout.
	drainIdleTimeout = 5 * time.Second
	// multipartOverheadAllowance covers boundaries/headers/fields when
	// comparing a declared Content-Length against the file-size limit.
	multipartOverheadAllowance = 64 << 10
	// diskHeadroomMax caps the staging headroom kept free
	// beyond all promises (round 35 low, total-based
	// round 36 medium): headroom is min(diskHeadroomMax,
	// 5% of TOTAL filesystem size), applied by BOTH
	// reserveInitial and grow.
	diskHeadroomMax = 512 << 20
	// diskCheckChunkBytes is the checkedTo rounding for
	// chunked staging growth (round 36 low): 1MiB, not
	// the 8MiB quota chunk, so the proven-but-unpromised
	// span other uploads must respect (see
	// othersUnwrittenLocked) stays small while statfs
	// still runs at most once per MiB of growth.
	diskCheckChunkBytes = 1 << 20
)

// diskHeadroom is the free space staging promises must
// leave untouched: 5% of the TOTAL filesystem size,
// capped at diskHeadroomMax (round 36 medium). The old
// 5%-of-avail rule did not preserve any margin: as
// staging filled the disk, avail shrank and so did the
// required headroom, letting later promises stage into
// the very margin earlier checks had kept. Total size
// is constant, so the margin is actually held. Falls
// back to avail when total is unknown (0).
func diskHeadroom(avail, total int64) int64 {
	base := total
	if base <= 0 {
		base = avail
	}
	if base <= 0 {
		return 0
	}
	if h := base / 20; h < diskHeadroomMax {
		return h
	}
	return diskHeadroomMax
}

// Bounded-drain budgets (vars so tests can shrink them).
var (
	drainRestCapBytes = int64(8 << 20)
	drainRestTimeout  = 10 * time.Second
)

// uploadHeartbeatInterval is how often a blocking network phase
// inside staging (ensure's quota probes / account switches, the
// destination check) refreshes the connection deadlines and the
// reservation heartbeat (round 9 M12). A var so tests can shrink it.
var uploadHeartbeatInterval = 15 * time.Second

// uploadHeartbeatState is the last-refresh timestamp shared by
// every heartbeat phase of one upload, so frequent fast phases
// (ensure per 256KiB staging flush) can skip redundant deadline
// resets.
type uploadHeartbeatState struct {
	mu   sync.Mutex
	last time.Time
}

// lazyUploadHeartbeat runs fn while keeping connection deadlines
// and the reservation heartbeat fresh, WITHOUT spawning a
// goroutine+ticker per call: ensure runs once per 256KiB staging
// flush, and the old always-on heartbeat goroutine was pure churn
// on the fast path (round 10). A runtime timer is armed instead;
// only if fn is still running after one interval does the timer
// start the periodic refresh goroutine, so a genuinely blocking
// network phase (quota probe, account switch, destination check)
// keeps exactly the old stall protection. Refreshes are also
// throttled via the shared state: a phase starting within half
// an interval of the last refresh skips its entry/exit refresh
// (the write deadline it would extend still has >1.5 intervals
// left, and the armed timer fires one interval in if fn blocks).
type lazyUploadHeartbeat struct {
	interval time.Duration
	state    *uploadHeartbeatState
	refresh  func()
}

func (h *lazyUploadHeartbeat) refreshNow() {
	h.state.mu.Lock()
	h.state.last = time.Now()
	h.state.mu.Unlock()
	h.refresh()
}

func (h *lazyUploadHeartbeat) refreshIfStale() {
	h.state.mu.Lock()
	stale := time.Since(h.state.last) >= h.interval/2
	if stale {
		h.state.last = time.Now()
	}
	h.state.mu.Unlock()
	if stale {
		h.refresh()
	}
}

func (h *lazyUploadHeartbeat) run(fn func()) {
	if h.interval <= 0 {
		h.interval = uploadHeartbeatInterval
	}
	h.refreshIfStale()
	var mu sync.Mutex
	stopped := false
	var done, exited chan struct{}
	timer := time.AfterFunc(h.interval, func() {
		mu.Lock()
		if stopped {
			mu.Unlock()
			return
		}
		done = make(chan struct{})
		exited = make(chan struct{})
		d, e := done, exited
		mu.Unlock()
		go func() {
			defer close(e)
			ticker := time.NewTicker(h.interval)
			defer ticker.Stop()
			// Refresh under mu, checking stopped first, so a
			// refresh can never run after run() returns and
			// the caller moves on to writing the response.
			refreshGuarded := func() bool {
				mu.Lock()
				defer mu.Unlock()
				if stopped {
					return false
				}
				h.refreshNow()
				return true
			}
			if !refreshGuarded() {
				return
			}
			for {
				select {
				case <-d:
					return
				case <-ticker.C:
					if !refreshGuarded() {
						return
					}
				}
			}
		}()
	})
	fn()
	mu.Lock()
	stopped = true
	d, e := done, exited
	mu.Unlock()
	timer.Stop()
	if d != nil {
		close(d)
		<-e
	}
	h.refreshIfStale()
}

// uploadTarget is the account currently claimed for this upload. It can
// switch mid-staging when growing the reservation on the current account
// fails and another account can claim the staged bytes instead.
type uploadTarget struct {
	email       string
	free        int64
	reservation *drive.UploadReservation
	// stamp is the health identity captured when this account was
	// claimed, refreshed when its client is acquired for the Drive
	// leg (see drive.HealthStamp).
	stamp drive.HealthStamp
}

// declaredReservationNeed is the up-front quota reservation for a
// declared Content-Length: the declared total includes multipart
// overhead (boundaries/headers/fields) that never reaches Drive, so
// reserving it verbatim rejects a file that exactly fits the free
// space. Reserve declared-minus-overhead-allowance instead, clamped
// to the account's free bytes; staging grows the reservation to the
// true staged size if the estimate was short.
func declaredReservationNeed(declared, free int64) int64 {
	need := declared - multipartOverheadAllowance
	if need < 0 {
		need = 0
	}
	if need > free {
		need = free
	}
	return need
}

// declaredStagingNeed is the up-front staging-disk
// promise for a declared Content-Length (round 42
// low): the declared total includes multipart overhead
// that never reaches the staging file, so promising it
// verbatim false-507'd a file that exactly fits the
// free disk (file == avail-headroom, declared ==
// file+overhead). Promise declared-minus-overhead
// instead, like the quota reservation; ensure()'s
// grow() extends the promise to the true staged size
// if the estimate was short, under the same shared
// accounting, so the disk still cannot overcommit by
// more than the bounded allowance per upload.
func declaredStagingNeed(declared int64) int64 {
	need := declared - multipartOverheadAllowance
	if need < 0 {
		return 0
	}
	return need
}

// roundedReservationNeed is the reservation target for staged bytes:
// chunked uploads reserve in reserveChunkBytes increments, but the
// rounded figure is clamped to the account limit (and never below
// the staged bytes themselves), so a file that exactly fits the
// free space is not rejected for the rounding slack.
func roundedReservationNeed(staged, limit int64, declared bool) int64 {
	rounded := staged
	if !declared {
		// Saturating round-up: staged near math.MaxInt64 (a huge
		// configured limit) must not wrap negative.
		rounded = middleware.SaturatingAdd(staged, reserveChunkBytes-1) / reserveChunkBytes * reserveChunkBytes
		if rounded < staged {
			rounded = staged
		}
	}
	if rounded > limit {
		rounded = limit
	}
	if rounded < staged {
		rounded = staged
	}
	return rounded
}

// diskSpaceFn is diskSpace, indirected so tests can
// simulate a nearly-full staging disk.
var diskSpaceFn = diskSpace

// --- local staging disk accounting ---
//
// A bare statfs check per upload overcommits the staging disk:
// parallel uploads all observe the same free bytes, all pass, and
// fill the disk together mid-staging. diskStagingReservation makes
// the check a promise instead. Each in-flight upload registers how
// many staging bytes it has promised to write (promised: the
// declared length up front, grown chunk by chunk for chunked
// uploads) and how many it has actually staged (staged, advanced
// from the previous ensure target). Growing a promise requires
// free bytes for the growth PLUS every other upload's
// promised-but-not-yet-staged bytes, checked and recorded under
// one mutex so the check-and-promise step is atomic. Bytes already
// staged are reflected in statfs itself and are not double-counted.
type diskStagingReservation struct {
	dir        string
	promised   int64 // bytes this upload may stage in total (exact, round 35)
	staged     int64 // bytes known written (previous ensure target)
	lastTarget int64 // most recent ensure target, staged by next call
	// checkedTo is how far a statfs check has proven room
	// (rounded up to diskCheckChunkBytes), and checkedGen
	// the diskStagingGen at that check. Round 36 low:
	// other uploads count max(promised, checkedTo) as
	// unwritten -- the exact-promise-only accounting
	// (round 35) let a later declared upload take the
	// space an earlier chunked upload had already proven
	// room for, shifting the 507 onto the chunked upload
	// that was there first. The 1MiB rounding bounds the
	// phantom span that priority costs. Growing within
	// checkedTo needs no new statfs only while no other
	// reservation changed since the check (generation
	// match); otherwise the proof is stale.
	checkedTo  int64
	checkedGen uint64
}

var (
	diskStagingMu   sync.Mutex
	diskStagingLive = map[*diskStagingReservation]struct{}{}
	// diskStagingGen bumps on every promise/staged change
	// (round 33 low): reserveInitial/grow statfs OUTSIDE the
	// mutex, and a snapshot taken before another upload
	// staged its promised bytes double-counted that space
	// (avail still included it while the other's unwritten
	// promise had already shrunk by the same amount). A
	// generation change during statfs invalidates the
	// snapshot and the check retries; after a few retries it
	// statfses under the lock instead of spinning.
	diskStagingGen uint64
)

func newDiskStagingReservation(dir string) *diskStagingReservation {
	d := &diskStagingReservation{dir: dir}
	diskStagingMu.Lock()
	diskStagingLive[d] = struct{}{}
	diskStagingMu.Unlock()
	return d
}

// release drops the promise. Idempotent; called when the handler
// returns and the staged file has been removed.
func (d *diskStagingReservation) release() {
	diskStagingMu.Lock()
	delete(diskStagingLive, d)
	diskStagingGen++
	diskStagingMu.Unlock()
}

// diskAvailSnapshot statfses dir outside diskStagingMu and
// reports whether the snapshot is still generation-fresh;
// stale snapshots must be retaken (see diskStagingGen).
func diskAvailSnapshot(dir string) (avail, total int64, gen uint64, err error) {
	diskStagingMu.Lock()
	gen = diskStagingGen
	diskStagingMu.Unlock()
	avail, total, err = diskSpaceFn(dir)
	return avail, total, gen, err
}

// markStaged records that staging is complete and the
// file on disk is exactly size bytes (round 37 low).
// Until then promised/checkedTo may exceed the staged
// bytes (declared Content-Length includes multipart
// overhead; checkedTo is rounded up), and that
// promised-but-unwritten span counted against other
// uploads for the WHOLE Drive leg -- a phantom promise
// that could 507 a concurrent upload on a nearly-full
// disk even though the bytes were already on disk and
// reflected in statfs. After markStaged the unwritten
// span is zero; the staged file itself stays accounted
// by statfs until release.
func (d *diskStagingReservation) markStaged(size int64) {
	diskStagingMu.Lock()
	d.staged = size
	d.lastTarget = size
	d.promised = size
	d.checkedTo = size
	diskStagingGen++
	d.checkedGen = diskStagingGen
	diskStagingMu.Unlock()
}

// promisedBytes reports the current staging promise, so ensure
// can tell whether growing to a target is pure bookkeeping
// (within the promise) or needs a statfs.
func (d *diskStagingReservation) promisedBytes() int64 {
	diskStagingMu.Lock()
	defer diskStagingMu.Unlock()
	return d.promised
}

// othersUnwrittenLocked sums other live uploads' promised-but-not-
// yet-staged bytes on the same staging directory. Caller holds
// diskStagingMu.
func (d *diskStagingReservation) othersUnwrittenLocked() int64 {
	var total int64
	for other := range diskStagingLive {
		if other == d || other.dir != d.dir {
			continue
		}
		// max(promised, checkedTo): a chunked upload's
		// statfs-proven span is spoken for even before
		// its exact promise grows into it (round 36 low).
		spoken := other.promised
		if other.checkedTo > spoken {
			spoken = other.checkedTo
		}
		if unwritten := spoken - other.staged; unwritten > 0 {
			total = middleware.SaturatingAdd(total, unwritten)
		}
	}
	return total
}

// reserveInitial promises a declared Content-Length up front, so a
// second declared upload is refused immediately instead of both
// staging until the disk fills. Round 35 low: the disk
// headroom applies here too -- staging must not promise
// the disk to the last byte.
func (d *diskStagingReservation) reserveInitial(declared int64) error {
	// statfs runs OUTSIDE diskStagingMu (round 9 M12): a hung
	// filesystem must not block every other upload's staging
	// accounting behind the global mutex. The check is still
	// atomic where it matters: others' unwritten promises are
	// recomputed under the lock after the statfs, so a promise
	// recorded while statfs ran is counted (conservatively,
	// against the slightly older avail snapshot), and bytes
	// another upload staged meanwhile reduce its unwritten
	// promise by the same amount they reduced avail.
	for attempt := 0; ; attempt++ {
		avail, total, gen, err := diskAvailSnapshot(d.dir)
		if err != nil {
			return err
		}
		diskStagingMu.Lock()
		if gen != diskStagingGen && attempt < 8 {
			diskStagingMu.Unlock()
			continue // snapshot may double-count staged bytes
		}
		if gen != diskStagingGen {
			// Churn outlasted retries: statfs under
			// the lock for a snapshot that cannot
			// go stale mid-check.
			avail, total, err = diskSpaceFn(d.dir)
			if err != nil {
				diskStagingMu.Unlock()
				return err
			}
		}
		need := middleware.SaturatingAdd(declared, d.othersUnwrittenLocked())
		need = middleware.SaturatingAdd(need, diskHeadroom(avail, total))
		if avail < need {
			diskStagingMu.Unlock()
			return errDiskFull
		}
		d.promised = declared
		d.checkedTo = declared
		diskStagingGen++
		d.checkedGen = diskStagingGen
		diskStagingMu.Unlock()
		return nil
	}
}

// grow extends the promise to target staged bytes, failing with
// errDiskFull when free space cannot cover the growth plus other
// uploads' unwritten promises and the safety margin. A target
// within the existing promise (declared upload staging as
// announced) needs no new check, only bookkeeping.
func (d *diskStagingReservation) grow(target int64) error {
	diskStagingMu.Lock()
	if d.lastTarget > d.staged {
		d.staged = d.lastTarget // previous chunk is on disk by now
		diskStagingGen++
		// Our own staged bookkeeping does not stale our
		// checkedTo proof (avail shrank by the same
		// bytes our unwritten promise shrank).
		d.checkedGen = diskStagingGen
	}
	// Within the exact promise, or within the statfs-
	// proven checkedTo while no other reservation changed
	// since the check: pure bookkeeping, promise stays
	// exact (round 35 low, no phantom rounding).
	if target <= d.promised ||
		(target <= d.checkedTo && d.checkedGen == diskStagingGen) {
		if target > d.promised {
			d.promised = target
			diskStagingGen++
			d.checkedGen = diskStagingGen
		}
		d.lastTarget = target
		diskStagingMu.Unlock()
		return nil
	}
	diskStagingMu.Unlock()
	// statfs outside the mutex (see reserveInitial),
	// generation-guarded against double-counting bytes
	// another upload staged meanwhile.
	for attempt := 0; ; attempt++ {
		avail, total, gen, err := diskAvailSnapshot(d.dir)
		if err != nil {
			return err
		}
		diskStagingMu.Lock()
		if gen != diskStagingGen && attempt < 8 {
			diskStagingMu.Unlock()
			continue
		}
		if gen != diskStagingGen {
			avail, total, err = diskSpaceFn(d.dir)
			if err != nil {
				diskStagingMu.Unlock()
				return err
			}
		}
		if target > d.promised {
			// Prove room for the rounded checkedTo
			// (statfs once per diskCheckChunkBytes of
			// growth) but promise only the exact
			// target. Exact-fit fallback: if the
			// rounded proof does not fit but the
			// exact target does, check exactly the
			// target. Need counts everything still
			// to write (desired-staged, round 36:
			// desired-promised ignored the own
			// promised-but-unwritten span, so
			// external disk consumption between
			// checks was never re-proven).
			desired := middleware.SaturatingAdd(target, diskCheckChunkBytes-1) / diskCheckChunkBytes * diskCheckChunkBytes
			if desired < target {
				desired = target
			}
			others := d.othersUnwrittenLocked()
			headroom := diskHeadroom(avail, total)
			need := middleware.SaturatingAdd(desired-d.staged, others)
			need = middleware.SaturatingAdd(need, headroom)
			if avail < need {
				exactNeed := middleware.SaturatingAdd(target-d.staged, others)
				exactNeed = middleware.SaturatingAdd(exactNeed, headroom)
				if avail < exactNeed {
					diskStagingMu.Unlock()
					return errDiskFull
				}
				desired = target
			}
			d.checkedTo = desired
			d.promised = target
			diskStagingGen++
			d.checkedGen = diskStagingGen
		}
		d.lastTarget = target
		diskStagingMu.Unlock()
		return nil
	}
}

// poolUnavailableForUpload reports whether no account can serve an
// upload at all (L12): the pool is empty, or every account has
// recorded non-ok health (dead grant / quota probe error). That is a
// 503 (service unavailable), not the 413 used when healthy accounts
// are simply full or fully reserved.
func poolUnavailableForUpload(pool *drive.Pool) bool {
	emails := pool.Emails()
	if len(emails) == 0 {
		return true
	}
	for _, email := range emails {
		if status, _ := pool.AccountHealth(email); status == drive.HealthOK {
			return false
		}
	}
	return true
}

// Upload mirrors POST /api/upload: receive one multipart
// file, verify the target folder, buffer it into a 0600 temp file, then send
// a resumable upload to the pooled account with the most free (capped) bytes.
//
// Quota/disk accounting (chunked uploads included):
//   - a declared Content-Length is reserved in full up front, retrying the
//     next account when the reservation fails;
//   - without one (chunked), the reservation grows incrementally as staging
//     grows, switching accounts if a grow fails and another account fits;
//   - local staging disk space is checked before and during staging, always;
//   - reservations are strict (no silent success on a stale quota cache)
//     and idle-expire, so abandoned uploads cannot pin quota.
//
// The Drive upload starts only after the whole multipart body is read, so a
// folder_id sent after the file part (or a second file part) is rejected
// clearly instead of being silently ignored.
func Upload(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var stateMu sync.Mutex
		responded := false
		tmpPath := ""
		var target *uploadTarget

		removeTmp := func() {
			stateMu.Lock()
			p := tmpPath
			tmpPath = ""
			stateMu.Unlock()
			if p != "" {
				unregisterUploadTemp(p)
				_ = os.Remove(p)
			}
		}
		// Panic-safe temp cleanup (round 33 low): every
		// exit path already removes the staging file, but a
		// panic between CreateTemp and the leg previously
		// orphaned it until the startup sweep.
		defer removeTmp()
		rc := http.NewResponseController(w)
		fail := func(status int, detail string) {
			stateMu.Lock()
			done := responded
			responded = true
			stateMu.Unlock()
			if done {
				return
			}
			removeTmp()
			_ = rc.SetReadDeadline(time.Time{})
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			writeErr(w, status, detail)
		}
		succeed := func(payload interface{}) {
			stateMu.Lock()
			done := responded
			responded = true
			stateMu.Unlock()
			if done {
				return
			}
			_ = rc.SetReadDeadline(time.Time{})
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			writeJSON(w, http.StatusOK, payload)
		}
		respondedNow := func() bool {
			stateMu.Lock()
			defer stateMu.Unlock()
			return responded
		}
		resetReadIdle := func() {
			_ = rc.SetReadDeadline(time.Now().Add(uploadIdleTimeout))
		}
		// withUploadHeartbeat runs fn (a blocking network phase:
		// ensure's quota probes/account switches, destination
		// checks) while refreshing the read/write deadlines and
		// the reservation heartbeat (round 9 M12). Without it a
		// slow quota probe inside ensure let the staging read
		// deadline expire mid-upload, so the next part read
		// failed as a client stall even though the client was
		// fine, and the reservation looked idle to the sweep.
		// The reservation is captured up front: fn may switch
		// accounts (assigning target), and the heartbeat
		// goroutine must not race that assignment — touching
		// the predecessor is harmless, and ensure touches the
		// successor itself before returning.
		heartbeatState := &uploadHeartbeatState{}
		withUploadHeartbeat := func(fn func()) {
			var res *drive.UploadReservation
			if target != nil {
				res = target.reservation
			}
			refresh := func() {
				resetReadIdle()
				_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if res != nil {
					res.Touch()
				}
			}
			(&lazyUploadHeartbeat{
				interval: uploadHeartbeatInterval,
				state:    heartbeatState,
				refresh:  refresh,
			}).run(fn)
		}

		// Client disconnect => drop the temp file (mirrors req.on('aborted')).
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		go func() {
			select {
			case <-r.Context().Done():
				removeTmp()
				cancel()
			case <-ctx.Done():
			}
		}()
		defer func() {
			if target != nil {
				target.reservation.Release()
			}
		}()

		declaredBytes := r.ContentLength // -1 when chunked/unknown
		perFileLimit := cfg.MaxUploadBytes()

		// Validate the multipart envelope BEFORE account
		// selection (round 10): an invalid Content-Type/boundary
		// previously still probed quota — and on the chunked
		// fresh-quota retry invalidated the whole pool's quota
		// cache — for a request that could never upload. Account
		// selection itself is deferred to the file part below
		// (selectInitialTarget), so a body with no file, bad
		// fields, or an invalid folder_id also never touches
		// quota accounting.
		mr, err := r.MultipartReader()
		if err != nil {
			w.Header().Set("Connection", "close")
			fail(http.StatusBadRequest, "Failed to read upload.")
			return
		}

		// Per-file limit BEFORE the disk reservation
		// (round 42 low): an over-limit declared upload
		// on a nearly-full staging disk previously
		// answered 507 (disk) instead of the honest 413
		// (file too large), and promised disk space for
		// a file that could never be accepted.
		if perFileLimit > 0 && declaredBytes > middleware.SaturatingAdd(perFileLimit, multipartOverheadAllowance) {
			w.Header().Set("Connection", "close")
			fail(http.StatusRequestEntityTooLarge,
				fmt.Sprintf("File exceeds the %s limit.", formatBytes(perFileLimit)))
			return
		}

		// Disk check always, before receiving the body. The check is
		// a reservation, not a bare statfs snapshot: concurrent
		// uploads each seeing the same free bytes would all pass
		// and then fill the disk together mid-staging. A declared
		// length is promised up front; chunked uploads grow their
		// promise in ensure() below. Released when the handler
		// returns (the staged file is gone by then).
		if err := os.MkdirAll(cfg.UploadTmpDir(), 0o700); err != nil {
			log.Printf("[Upload] staging dir unavailable: %s", logErrStatus(err))
			fail(http.StatusInternalServerError, "Upload staging is unavailable.")
			return
		}
		diskRes := newDiskStagingReservation(cfg.UploadTmpDir())
		defer diskRes.release()
		if declaredBytes > 0 {
			if err := diskRes.reserveInitial(declaredStagingNeed(declaredBytes)); err != nil {
				if errors.Is(err, errDiskFull) {
					fail(http.StatusInsufficientStorage, "Not enough local disk space to stage this upload.")
				} else {
					log.Printf("[Upload] disk check failed: %s", logErrStatus(err))
					fail(http.StatusInternalServerError, "Upload staging is unavailable.")
				}
				return
			}
		} else if _, _, derr := diskSpaceFn(cfg.UploadTmpDir()); derr != nil {
			log.Printf("[Upload] disk check failed: %s", logErrStatus(derr))
			fail(http.StatusInternalServerError, "Upload staging is unavailable.")
			return
		}

		// Pick an account and claim the initial reservation, retrying the
		// next account when reserving on the best one fails.
		tried := map[string]bool{}
		pickTarget := func(needFor func(email string, free int64) int64) bool {
			for len(tried) < pool.Size() {
				if ctx.Err() != nil {
					// Client gone: do not probe or reserve
					// quota for a dead upload (round 10).
					return false
				}
				email, free, err := pool.BestUploadAccountExcluding(ctx, tried)
				if err != nil {
					return false
				}
				tried[email] = true
				need := needFor(email, free)
				if need > free {
					continue
				}
				res := pool.NewUploadReservation(email)
				if res.Grow(ctx, need) {
					if target != nil {
						target.reservation.Release()
					}
					target = &uploadTarget{email: email, free: free, reservation: res,
						stamp: pool.CaptureHealthStamp(email)}
					return true
				}
				res.Release()
			}
			return false
		}

		initialNeed := func(_ string, free int64) int64 {
			if declaredBytes > 0 {
				return declaredReservationNeed(declaredBytes, free)
			}
			if free < reserveChunkBytes {
				return free
			}
			return reserveChunkBytes
		}
		// Effective byte limit for the staged file; recomputed on switch.
		limitFor := func(free int64) int64 {
			limit := free
			if perFileLimit > 0 && perFileLimit < limit {
				limit = perFileLimit
			}
			return limit
		}

		// selectInitialTarget picks the upload account and claims
		// the initial reservation. Deferred until the file part
		// is seen and its folder validated (round 10, see the
		// MultipartReader note above): invalid multipart, a
		// missing file, or a bad folder_id must not probe or
		// invalidate quota. Returns the failure status/detail.
		// allowQuotaInvalidation gates the chunked fresh-quota
		// retry's pool-wide quota invalidation (round 13 M7/low):
		// only a destination already proven good may churn the
		// quota cache; an uncertain destination verdict must not.
		selectInitialTarget := func(allowQuotaInvalidation bool) (int, string, bool) {
			if pool.Size() == 0 {
				if !pool.ReloadDirty() || !pool.ReloadThrottled(ctx) || pool.Size() == 0 {
					return http.StatusServiceUnavailable, "No Google Drive account is connected.", false
				}
			}
			if !pickTarget(initialNeed) {
				// Chunked uploads get one fresh-quota retry: the cached
				// quota snapshot may be stale (space freed outside the
				// panel, or a probe error cached briefly), and accounts
				// already in the tried set must be reconsidered against
				// fresh numbers before declaring the pool full (M7).
				// Declared uploads keep the cached accounting: the cache
				// carries ReleaseAndAdjustQuota deductions for uploads
				// Google's quota may not reflect yet, and invalidating
				// it would let the next declared upload overcommit.
				picked := false
				// A disconnected client must not trigger the
				// pool-wide quota invalidation below (round 10):
				// the retry exists for a live upload facing a
				// stale snapshot, not as a cache-flush lever.
				if declaredBytes <= 0 && allowQuotaInvalidation && ctx.Err() == nil {
					// Invalidate only the accounts actually tried:
					// dropping every account's cache also dropped
					// completed-upload deductions pool-wide (now
					// preserved by pending deductions, but there is
					// still no reason to force re-probes of accounts
					// this upload never considered).
					// The scanned set is every pooled account:
					// BestUploadAccountExcluding considered all of
					// them (cached-full accounts error before ever
					// entering `tried`), so invalidating only
					// `tried` — empty in the common case, and empty
					// is now a no-op — would never refresh the
					// stale-full snapshot this retry exists for.
					pool.InvalidateQuota(pool.Emails()...)
					tried = map[string]bool{}
					picked = pickTarget(initialNeed)
				}
				if !picked {
					if poolUnavailableForUpload(pool) {
						return http.StatusServiceUnavailable,
							"No storage account is currently available. Reconnect an account or try again shortly.", false
					}
					return http.StatusRequestEntityTooLarge,
						"Not enough storage left, or it is fully reserved by uploads already in progress. Try again shortly.", false
				}
			}
			if declaredBytes > middleware.SaturatingAdd(limitFor(target.free), multipartOverheadAllowance) {
				detail := fmt.Sprintf(
					"Not enough storage left. The per-account cap of %s is reached; %s remains.",
					formatBytes(cfg.AccountStorageCapBytes()), formatBytes(target.free))
				target.reservation.Release()
				target = nil
				return http.StatusRequestEntityTooLarge, detail, false
			}
			return 0, "", true
		}

		// desiredReservation is the reservation target for staged
		// bytes when the account's true free space is not yet known
		// (fresh-quota retry): chunk-rounded, clamped only by the
		// per-file limit.
		desiredReservation := func(targetBytes int64) int64 {
			limitCap := perFileLimit
			if limitCap <= 0 {
				limitCap = math.MaxInt64
			}
			return roundedReservationNeed(targetBytes, limitCap, declaredBytes > 0)
		}
		// switchAccount re-picks an account for everything staged so
		// far against FRESH quota (M7): the tried accounts' cached
		// quotas are invalidated (only theirs — a pool-wide
		// invalidation forced re-probes everywhere and used to drop
		// completed-upload deductions; pending deductions in the
		// pool now preserve those regardless) and the tried set is
		// reset to just the current account, so accounts tried
		// earlier in this upload are reconsidered — their snapshot
		// free space may have been stale. The current account is
		// excluded here because its fresh grow was already attempted
		// (and a new reservation on it would double-count the
		// existing one); pickTarget only releases the current
		// reservation once a successor claims the staged bytes, so a
		// failed switch keeps the old claim. Switches are capped:
		// two accounts ping-ponging (each fresh probe alternately
		// looking roomier) must not re-probe Google per chunk for
		// the whole upload.
		switches := 0
		const maxAccountSwitches = 8
		switchAccount := func(targetBytes int64) bool {
			if ctx.Err() != nil {
				// Disconnected: no quota invalidation or
				// re-probe for a dead upload (round 10).
				return false
			}
			if switches >= maxAccountSwitches {
				return false
			}
			switches++
			// Scanned set: every account except the current
			// target (excluded from the re-pick because its
			// fresh grow already failed). Passing only `tried`
			// missed the switch target itself — excluded from
			// `tried` on the first switch — and an empty list
			// is a no-op, not pool-wide.
			scanned := make([]string, 0, pool.Size())
			for _, email := range pool.Emails() {
				if email != target.email {
					scanned = append(scanned, email)
				}
			}
			pool.InvalidateQuota(scanned...)
			tried = map[string]bool{target.email: true}
			return pickTarget(func(_ string, free int64) int64 {
				if free < targetBytes {
					return middleware.SaturatingAdd(free, 1)
				}
				return roundedReservationNeed(targetBytes, limitFor(free), declaredBytes > 0)
			})
		}
		// refreshOrSwitch handles staged bytes beyond the free-space
		// snapshot taken when the account was claimed (M7): the
		// snapshot may be stale, so before failing with 413 it
		// (1) invalidates the current account's cached quota and
		// tries to grow the existing reservation against a fresh
		// probe, then (2) re-picks another account against fresh
		// quota. Only when both fail is the file really too big.
		refreshOrSwitch := func(targetBytes int64) bool {
			desired := desiredReservation(targetBytes)
			if desired <= target.reservation.Bytes() {
				// Already reserved; only the snapshot was low.
				if desired > target.free {
					target.free = desired
				}
				return targetBytes <= limitFor(target.free)
			}
			if ctx.Err() != nil {
				return false // disconnected: do not invalidate quota (round 10)
			}
			pool.InvalidateQuota(target.email)
			if target.reservation.Grow(ctx, desired-target.reservation.Bytes()) {
				if desired > target.free {
					target.free = desired
				}
				// Learn the true fresh free space so later chunks
				// do not re-probe: BestUploadAccountExcluding with
				// every other account excluded reads the quota the
				// Grow just probed, net of reservations; adding our
				// own reservation back gives the account total.
				exclude := map[string]bool{}
				for _, email := range pool.Emails() {
					if email != target.email {
						exclude[email] = true
					}
				}
				if email, free, err := pool.BestUploadAccountExcluding(ctx, exclude); err == nil && email == target.email {
					if eff := middleware.SaturatingAdd(free, target.reservation.Bytes()); eff > target.free {
						target.free = eff
					}
				}
				return targetBytes <= limitFor(target.free)
			}
			// Exact-fit fallback: the chunk-rounded desired amount
			// may exceed the fresh free space while the staged
			// bytes themselves fit.
			if targetBytes > target.reservation.Bytes() &&
				target.reservation.Grow(ctx, targetBytes-target.reservation.Bytes()) {
				if targetBytes > target.free {
					target.free = targetBytes
				}
				return targetBytes <= limitFor(target.free)
			}
			if switchAccount(targetBytes) {
				return targetBytes <= limitFor(target.free)
			}
			return false
		}

		declaredSwitches := 0
		// ensure grows the reservation (and re-checks disk) ahead of the
		// staged bytes. Called by the staging sink before each write.
		// The heartbeat wrapper keeps the connection deadlines and
		// reservation alive across its network ops (round 9 M12).
		ensureInner := func(targetBytes int64) error {
			if perFileLimit > 0 && targetBytes > perFileLimit {
				return errExceeded
			}
			if targetBytes > limitFor(target.free) {
				// Chunked only (see the initial-pick comment):
				// declared uploads trust the snapshot accounting.
				if declaredBytes > 0 || !refreshOrSwitch(targetBytes) {
					return errExceeded
				}
			}
			// Disk: the promise grows under the shared staging
			// accounting, so parallel uploads cannot overcommit
			// the same free bytes (see diskStagingReservation).
			if err := diskRes.grow(targetBytes); err != nil {
				if errors.Is(err, errDiskFull) {
					return errDiskFull
				}
				log.Printf("[Upload] disk check failed: %s", logErrStatus(err))
				return fmt.Errorf("%w: %w", errStagingWrite, err)
			}
			rounded := roundedReservationNeed(targetBytes, limitFor(target.free), declaredBytes > 0)
			if !target.reservation.Live() {
				// Swept while staging trickled (round 33
				// low): reclaim the full reservation
				// before staging more against quota
				// another upload may have taken. Grow(0)
				// re-reserves the swept bytes or fails;
				// on failure fall through to the switch
				// logic below via the delta path.
				if !target.reservation.Grow(ctx, 0) && rounded <= target.reservation.Bytes() {
					switched := false
					if declaredBytes <= 0 {
						switched = switchAccount(targetBytes)
					} else if declaredSwitches < maxAccountSwitches {
						declaredSwitches++
						switched = pickTarget(func(_ string, free int64) int64 {
							if free < targetBytes {
								return middleware.SaturatingAdd(free, 1)
							}
							return roundedReservationNeed(targetBytes, limitFor(free), true)
						})
					}
					if !switched {
						return errReserveFailed
					}
					rounded = roundedReservationNeed(targetBytes, limitFor(target.free), declaredBytes > 0)
				}
			}
			if rounded > target.reservation.Bytes() {
				delta := rounded - target.reservation.Bytes()
				if !target.reservation.Grow(ctx, delta) {
					grown := false
					if declaredBytes <= 0 && ctx.Err() == nil {
						// Stale cached quota may be why the grow
						// failed: invalidate and retry once against
						// a fresh probe before switching (M7).
						pool.InvalidateQuota(target.email)
						if target.reservation.Grow(ctx, delta) {
							grown = true
							if rounded > target.free {
								target.free = rounded
							}
						}
					}
					if !grown {
						// Switch accounts: the successor must claim
						// everything staged so far in one
						// reservation, with exact-fit clamping
						// against ITS free space. Chunked uploads
						// re-pick against fresh quota with the tried
						// set reset (switchAccount); declared
						// uploads keep the snapshot accounting and
						// the tried set as-is.
						switched := false
						if declaredBytes <= 0 {
							switched = switchAccount(targetBytes)
						} else if declaredSwitches < maxAccountSwitches {
							// Declared switches were uncapped
							// (only pool-bounded via `tried`, which
							// a large pool makes a long re-probe
							// chain per chunk): same cap as the
							// chunked switch path.
							declaredSwitches++
							switched = pickTarget(func(_ string, free int64) int64 {
								if free < targetBytes {
									return middleware.SaturatingAdd(free, 1)
								}
								return roundedReservationNeed(targetBytes, limitFor(free), true)
							})
						}
						if !switched {
							return errReserveFailed
						}
						if targetBytes > limitFor(target.free) {
							return errExceeded
						}
					}
				}
			}
			target.reservation.Touch()
			return nil
		}
		ensure := func(targetBytes int64) (err error) {
			// Fast path (round 10): within the free-space
			// snapshot, the existing reservation, and the disk
			// promise, ensureInner is pure bookkeeping — no
			// network, no statfs — so skip the heartbeat
			// entirely instead of arming it per 256KiB flush.
			if target != nil && target.reservation.Live() && targetBytes <= limitFor(target.free) &&
				roundedReservationNeed(targetBytes, limitFor(target.free), declaredBytes > 0) <= target.reservation.Bytes() &&
				targetBytes <= diskRes.promisedBytes() {
				return ensureInner(targetBytes)
			}
			withUploadHeartbeat(func() { err = ensureInner(targetBytes) })
			return err
		}

		// failPart answers promptly for a part that will not be
		// (fully) read, then bounded-drains it and any trailing
		// parts. The part is never Close()d / advanced past
		// unless EOF was observed inside the drain budget
		// (round 9 H4: Part.Close and NextPart drain unbounded).
		// Connection: close because the body may be abandoned
		// mid-part; the server must not try to reuse it.
		failPart := func(part *multipart.Part, status int, detail string) {
			w.Header().Set("Connection", "close")
			fail(status, detail)
			drainRestFrom(r, rc, mr, part)
		}

		folderID := cfg.RootFolderID()
		folderIDSeen := false
		fileSeen := false
		partsSeen := 0
		fieldsSeen := 0
		var filename, mimeType, uploadFolder string
		var stagedSize int64

		for {
			resetReadIdle()
			part, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				if !respondedNow() {
					log.Printf("[Upload] multipart read failed: %s", logErrStatus(err))
					w.Header().Set("Connection", "close")
					fail(http.StatusBadRequest, "Failed to read upload.")
				}
				return
			}
			partsSeen++
			if partsSeen > maxMultipartParts {
				failPart(part, http.StatusBadRequest, "Failed to read upload: too many parts.")
				return
			}
			if part.FileName() == "" {
				fieldsSeen++
				if fieldsSeen > maxMultipartFields {
					failPart(part, http.StatusBadRequest, "Failed to read upload: too many form fields.")
					return
				}
				resetReadIdle()
				val, ferr := io.ReadAll(io.LimitReader(part, maxFieldBytes+1))
				// No part.Close(): on error / oversize the
				// remainder is unread and Close would drain
				// it unbounded (H4). On success the part is
				// at EOF and NextPart advances safely.
				if ferr != nil {
					log.Printf("[Upload] field read failed: %s", logErrStatus(ferr))
					failPart(part, http.StatusBadRequest, "Failed to read upload.")
					return
				}
				if len(val) > maxFieldBytes {
					failPart(part, http.StatusBadRequest, "Failed to read upload: field too large.")
					return
				}
				if part.FormName() == "folder_id" {
					if fileSeen {
						fail(http.StatusBadRequest, "folder_id must be sent before the file part.")
						drainRest(r, rc, mr)
						return
					}
					if folderIDSeen {
						fail(http.StatusBadRequest, "folder_id was sent more than once.")
						drainRest(r, rc, mr)
						return
					}
					folderIDSeen = true
					if v := strings.TrimSpace(string(val)); v != "" {
						folderID = v
					}
				}
				continue
			}

			if fileSeen {
				failPart(part, http.StatusBadRequest, "Only one file per upload is allowed.")
				return
			}
			fileSeen = true
			uploadFolder = folderID
			filename = sanitizeName(baseName(part.FileName()))
			if filename == "" {
				filename = "upload"
			}
			mimeType = part.Header.Get("Content-Type")
			if mimeType == "" {
				mimeType = "application/octet-stream"
			}
			// Validate the part mime BEFORE staging or
			// quota work (round 33 low): a malformed
			// Content-Type previously staged the whole
			// file and only failed at the Drive leg.
			// Folder/shortcut mimes are not uploadable
			// file types either.
			if mediaType, _, merr := mime.ParseMediaType(mimeType); merr != nil ||
				len(mimeType) > 255 || mediaType == drive.FolderMimeType ||
				mediaType == shortcutMimeType ||
				// Google-native types cannot be created by
				// media upload (round 34 low): reject before
				// staging instead of after the whole file
				// is buffered and the leg fails at Google.
				strings.HasPrefix(mediaType, "application/vnd.google-apps.") {
				failPart(part, http.StatusBadRequest, "Invalid file Content-Type.")
				return
			}

			reject := func(status int, detail string) {
				failPart(part, status, detail)
			}

			if uploadFolder == rootPlaceholder || uploadFolder == "" {
				reject(http.StatusBadRequest, "ROOT_FOLDER_ID is not configured yet.")
				return
			}
			if !isValidDriveID(uploadFolder) {
				reject(http.StatusBadRequest, "Invalid folder_id.")
				return
			}
			if respondedNow() {
				// Abandon the unread part (never Close it:
				// unbounded drain, H4); returning lets the
				// server close the connection.
				return
			}
			// Round 11 M1: a destination folder whose tree
			// is being permanently deleted must not accept
			// an upload (it would land in a dying folder
			// and be deleted with it, or resurrect part of
			// the tree). Checked before any quota probe /
			// invalidation, for declared and chunked
			// uploads alike, and re-checked before the
			// Drive leg in case the delete starts while
			// staging.
			if folderDeleteInProgress(uploadFolder) {
				reject(http.StatusConflict, "Destination folder is being deleted. Try again shortly.")
				return
			}
			// Destination validation BEFORE account
			// selection (round 11): selection probes quota
			// and, on the chunked fresh-quota retry,
			// invalidates the pool's quota cache — churn a
			// request headed for a trashed/outside/non-
			// folder destination must not cause. Validated
			// through the primary client when one exists;
			// only definitive verdicts (410/403/400) reject
			// here. An uncertain verdict (503/500: the
			// checker may simply be unable to see the
			// folder) falls through to the authoritative
			// check through the selected upload account
			// below — but it does not earn the chunked
			// quota-invalidation retry (round 13 low).
			//
			// Round 13 M7: no primary client is not a reason
			// to skip this check (previously a chunked
			// upload with no primary went straight to
			// selection, invalidating quota for a
			// destination never validated). An empty-but-
			// dirty pool is reloaded first, and any pooled
			// client can serve as checker — checking needs
			// no quota probe. Only a pool with no client at
			// all falls through to selection's 503.
			destProven := false
			checkerSvc, checkerStamp, perr := pool.PrimaryClientStamped()
			if perr != nil && pool.Size() == 0 && pool.ReloadDirty() {
				withUploadHeartbeat(func() { pool.ReloadThrottled(ctx) })
				checkerSvc, checkerStamp, perr = pool.PrimaryClientStamped()
			}
			if perr != nil {
				for _, email := range pool.Emails() {
					if svc, stamp := pool.ClientByEmailStamped(email); svc != nil {
						checkerSvc, checkerStamp, perr = svc, stamp, nil
						break
					}
				}
			}
			if perr == nil && checkerSvc != nil {
				// Ancestor-chain registry check (round 12
				// H1): destination may sit below a deleting
				// tree even when its own id is unregistered
				// (enumeration has not reached it yet).
				// Round 13 M7: only a PROVEN blocked verdict
				// rejects pre-staging; an uncertain ancestor
				// walk (ancErr) falls through like an
				// uncertain destination verdict — the
				// authoritative pre-leg registry check
				// still fails closed before anything lands.
				var ancBlocked bool
				var ancErr error
				withUploadHeartbeat(func() {
					ancBlocked, ancErr = folderDeleteBlocks(ctx, pool, checkerSvc, checkerStamp, uploadFolder)
				})
				if ancErr != nil {
					log.Printf("[Upload] pre-staging ancestor check uncertain for %s (falling through): %s", logRef(uploadFolder), logErrStatus(ancErr))
				} else if ancBlocked {
					reject(http.StatusConflict, "Destination folder is being deleted. Try again shortly.")
					return
				}
				var preStatus int
				var preDetail string
				var preOK bool
				withUploadHeartbeat(func() {
					preStatus, preDetail, preOK = checkDestFolder(ctx, cfg, pool, checkerSvc, uploadFolder, checkerStamp)
				})
				if !preOK && (preStatus == http.StatusGone ||
					preStatus == http.StatusForbidden ||
					preStatus == http.StatusBadRequest) {
					reject(preStatus, preDetail)
					return
				}
				destProven = preOK
				if respondedNow() {
					return
				}
			}
			// Account selection, deferred until the file part
			// and folder are validated (round 10). The
			// heartbeat keeps the read deadline fresh while
			// quota probes run and the client is mid-send.
			var selStatus int
			var selDetail string
			var selOK bool
			withUploadHeartbeat(func() {
				selStatus, selDetail, selOK = selectInitialTarget(destProven)
			})
			if !selOK {
				if ctx.Err() != nil {
					return // client gone; nothing to answer
				}
				reject(selStatus, selDetail)
				return
			}
			svc, stamp := pool.ClientByEmailStamped(target.email)
			if svc == nil {
				reject(http.StatusInternalServerError, "Upload preparation failed: the upload account is no longer available.")
				return
			}
			target.stamp = stamp
			// Round 33 low: when the pre-staging check
			// already proved the destination through this
			// very account's service, repeating the same
			// (cached-verdict) check seconds later is a
			// wasted Drive walk; the authoritative fresh
			// re-verify still runs before the leg.
			if !(destProven && checkerSvc == svc) {
				var destStatus int
				var destDetail string
				var destOK bool
				withUploadHeartbeat(func() {
					destStatus, destDetail, destOK = checkDestFolder(ctx, cfg, pool, svc, uploadFolder, stamp)
				})
				if !destOK {
					reject(destStatus, destDetail)
					return
				}
			}
			if respondedNow() {
				// Abandon the unread part (never Close it:
				// unbounded drain, H4); returning lets the
				// server close the connection.
				return
			}

			tmp, terr := os.CreateTemp(cfg.UploadTmpDir(), "upload_*")
			if terr != nil {
				log.Printf("[Upload] temp file failed: %s", logErrStatus(terr))
				if isDiskFullErr(terr) {
					reject(http.StatusInsufficientStorage, "Not enough local disk space to stage this upload.")
				} else {
					reject(http.StatusInternalServerError, "Failed to stage the upload.")
				}
				return
			}
			stateMu.Lock()
			tmpPath = tmp.Name()
			stateMu.Unlock()
			registerUploadTemp(tmp.Name())

			log.Printf("[Upload] Receiving '%s', staging to disk...", logRef(filename))
			resetReadIdle()
			// onProgress is throttled to 5s inside copyStaging.
			// Touch the reservation there too, not only in
			// ensure: a slow trickle that has not yet filled
			// the 256KiB staging buffer never calls ensure,
			// so the reservation looked idle and could be
			// swept mid-upload while bytes were still
			// arriving (M1). target is read at call time, so
			// an account switch touches the successor.
			stagingProgress := func() {
				resetReadIdle()
				if target != nil && target.reservation != nil {
					target.reservation.Touch()
				}
			}
			written, cerr := copyStaging(tmp, part, perFileLimit, ensure, stagingProgress)
			// No part.Close(): on a staging error the part
			// remainder is unread and Close would drain it
			// unbounded (H4); on success it is at EOF.
			if cerr != nil {
				w.Header().Set("Connection", "close")
				tmp.Close()
				removeTmp()
				switch {
				case errors.Is(cerr, errExceeded):
					limitMsg := fmt.Sprintf("File exceeds the %s limit.", formatBytes(perFileLimit))
					if perFileLimit <= 0 || target.free < perFileLimit {
						limitMsg = fmt.Sprintf(
							"Not enough storage left. The per-account cap of %s is reached; %s remains.",
							formatBytes(cfg.AccountStorageCapBytes()), formatBytes(target.free))
					}
					fail(http.StatusRequestEntityTooLarge, limitMsg)
				case errors.Is(cerr, errReserveFailed):
					if poolUnavailableForUpload(pool) {
						fail(http.StatusServiceUnavailable,
							"No storage account is currently available. Reconnect an account or try again shortly.")
					} else {
						fail(http.StatusRequestEntityTooLarge,
							"Storage is fully reserved by uploads already in progress. Try again shortly.")
					}
				case errors.Is(cerr, errDiskFull) || isDiskFullErr(cerr):
					// Staging ran out of local disk (ENOSPC on
					// write included): 507, not a client 400 (L9).
					log.Printf("[Upload] staging disk full: %s", logErrStatus(cerr))
					fail(http.StatusInsufficientStorage,
						"Not enough local disk space to stage this upload.")
				case errors.Is(cerr, errStagingWrite):
					// Other staging write faults (EIO etc.) are
					// server-side: 500, not 400 (L9).
					log.Printf("[Upload] staging write failed: %s", logErrStatus(cerr))
					fail(http.StatusInternalServerError, "Failed to stage the upload.")
				default:
					log.Printf("[Upload] receive failed: %s", logErrStatus(cerr))
					fail(http.StatusBadRequest, "Failed to receive the file.")
				}
				drainRestFrom(r, rc, mr, part)
				return
			}
			stagedSize = written
			diskRes.markStaged(stagedSize)
			if err := tmp.Close(); err != nil {
				removeTmp()
				log.Printf("[Upload] temp close failed: %s", logErrStatus(err))
				if isDiskFullErr(err) {
					fail(http.StatusInsufficientStorage, "Not enough local disk space to stage this upload.")
				} else {
					fail(http.StatusInternalServerError, "Failed to stage the upload.")
				}
				drainRest(r, rc, mr)
				return
			}
			// Keep reading: trailing parts are validated before the Drive
			// upload starts (folder_id after the file, extra files, caps).
		}

		if !fileSeen {
			if !respondedNow() {
				fail(http.StatusBadRequest, "No file was uploaded.")
			}
			return
		}
		if respondedNow() {
			removeTmp()
			return
		}
		_ = rc.SetReadDeadline(time.Time{})

		stateMu.Lock()
		stagedPath := tmpPath
		stateMu.Unlock()

		svc, stamp := pool.ClientByEmailStamped(target.email)
		if svc == nil {
			removeTmp()
			fail(http.StatusInternalServerError, "Upload preparation failed: the upload account is no longer available.")
			return
		}
		target.stamp = stamp
		// Round 11 M1 / round 12 H1 / round 14 M6: register
		// the destination as upload-in-flight FIRST (atomic
		// against a delete claim via lockMutationGateChecked),
		// and only then run the fresh destination re-verify.
		// Previously the fresh check ran before registration:
		// a delete could claim + delete the tree + release
		// during that walk, the registry recheck then saw an
		// empty registry, and the leg uploaded into a deleted
		// folder. Registered first, any delete claiming this
		// destination (or enumerating down to it) conflicts
		// honestly for the whole leg; registration is released
		// after the post-leg recheck below.
		releaseGate, blocked, berr := lockMutationGateChecked(ctx, pool, svc, stamp, uploadFolder)
		if berr != nil {
			removeTmp()
			fail(http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		} else if blocked {
			removeTmp()
			fail(http.StatusConflict, "Destination folder is being deleted. Try again shortly.")
			return
		}
		releaseUploadDest := registerUploadDest(uploadFolder)
		releaseGate()
		defer releaseUploadDest()
		// Drive leg, with bounded retry on another account
		// for DEFINITIVE quota/auth failures (round 33 M4):
		// the staged file is already on disk, so a leg that
		// Google definitively refused (nothing landed) can
		// be re-attempted via the next account instead of
		// failing the whole upload. Each attempt gets a
		// fresh reservation claim, fresh destination
		// re-verify, twin registration and landed snapshot.
		// Ambiguous errors never blind-retry: they keep the
		// landed-lookup path below.
		var uploaded *gdrive.File
		legTried := map[string]bool{}
		// Round 34: the twin registration is acquired ONCE
		// for the whole leg sequence, not per attempt. A
		// per-attempt acquire overlapped the previous
		// attempt's tombstone, so the retry's snapshot was
		// skipped and its landed claim suppressed -- an
		// ambiguous retry then reported failure for a file
		// that landed, and a manual retry duplicated it.
		// The deferred release also covers panics in the
		// leg (round 34 low: a panic leaked the twin entry
		// as permanently active). twinClean=false only
		// while a leg outcome is ambiguous/unknown.
		var twin *uploadTwinHandle
		twinClean := true
		defer func() {
			if twin == nil {
				return
			}
			if twinClean {
				twin.ReleaseClean()
			} else {
				twin.Release()
			}
		}()
		// pickNextLegAccount claims the staged bytes on
		// another pooled account (skipping legTried) and
		// points svc/stamp/target at it.
		pickNextLegAccount := func() bool {
			for {
				tried = map[string]bool{}
				for email := range legTried {
					tried[email] = true
				}
				if !pickTarget(func(_ string, free int64) int64 {
					if free < stagedSize {
						return middleware.SaturatingAdd(free, 1)
					}
					return stagedSize
				}) {
					return false
				}
				nextSvc, nextStamp := pool.ClientByEmailStamped(target.email)
				if nextSvc == nil {
					legTried[target.email] = true
					continue
				}
				svc, stamp = nextSvc, nextStamp
				target.stamp = stamp
				return true
			}
		}
		legAttempts := 0
		destRetries := 0
		for {
			// The account may have switched during
			// staging (or on a leg retry), and the
			// destination may have been trashed/moved
			// while the file was receiving: re-verify
			// FRESH through the account that will
			// actually upload, immediately before the
			// leg. A cached verdict from before staging
			// must not land the file in a folder that
			// is no longer in the archive.
			if status, detail, ok := checkDestFolderFresh(ctx, cfg, pool, svc, uploadFolder, stamp); !ok {
				// Round 34 low: an UNCERTAIN verdict
				// (503/502: this account cannot prove
				// the destination) on a retry account
				// must not end the upload when another
				// pooled account may see the folder
				// fine. Definitive verdicts
				// (410/403/400) stop immediately.
				if (status == http.StatusServiceUnavailable || status == http.StatusBadGateway) &&
					destRetries < pool.Size() && ctx.Err() == nil {
					destRetries++
					legTried[target.email] = true
					log.Printf("[Upload] destination check uncertain via %s (%d); trying another account", logRef(target.email), status)
					if pickNextLegAccount() {
						continue
					}
				}
				removeTmp()
				fail(status, detail)
				return
			}
			// Re-validate/extend the reservation right
			// before the leg (it may have been
			// idle-swept while staging finished), then
			// pin it so the sweep cannot reclaim it
			// mid-leg however long Google takes between
			// chunk reads.
			if !target.reservation.Ensure(ctx) {
				if destRetries < pool.Size() && ctx.Err() == nil {
					destRetries++
					legTried[target.email] = true
					if pickNextLegAccount() {
						continue
					}
				}
				removeTmp()
				fail(http.StatusRequestEntityTooLarge,
					"Storage is fully reserved by uploads already in progress. Try again shortly.")
				return
			}
			unpin := target.reservation.Pin()
			log.Printf("[Upload] Sending '%s' to Google Drive (%s)", logRef(filename), logRef(target.email))
			src, oerr := os.Open(stagedPath)
			if oerr != nil {
				unpin()
				removeTmp()
				log.Printf("[Upload] staged file open failed: %s", logErrStatus(oerr))
				fail(http.StatusInternalServerError, "Failed to stage the upload.")
				return
			}
			// Idle-progress watchdog for the Drive leg +
			// reservation heartbeat. Progress touches on
			// every chunk read, every chunk ack
			// (ProgressUpdater), and via touchReader's
			// grace ticker during a chunk transfer
			// (round 34), so a slow-but-progressing leg
			// is not killed.
			uploadCtx, uploadCancel := context.WithCancel(ctx)
			var lastProgress atomic.Int64
			lastProgress.Store(time.Now().UnixNano())
			res := target.reservation
			progress := func() {
				lastProgress.Store(time.Now().UnixNano())
				res.Touch()
			}
			watchdogDone := make(chan struct{})
			go func() {
				ticker := time.NewTicker(30 * time.Second)
				defer ticker.Stop()
				for {
					select {
					case <-watchdogDone:
						return
					case <-ticker.C:
						idle := time.Since(time.Unix(0, lastProgress.Load()))
						if idle > uploadDriveIdleTimeout {
							log.Printf("[Upload] Drive leg stalled for %s, cancelling", idle)
							uploadCancel()
							return
						}
					}
				}
			}()
			// Panic-safe leg cleanup (round 35 low): a
			// panic in snapshot/resumeUpload previously
			// leaked the watchdog goroutine, the staged
			// file descriptor and the reservation pin.
			// cleanup runs exactly once, on the normal
			// path below or via this defer on panic.
			var tr *touchReader
			var legCleanupOnce sync.Once
			legCleanup := func() {
				legCleanupOnce.Do(func() {
					if tr != nil {
						tr.Close()
					}
					close(watchdogDone)
					uploadCancel()
					src.Close()
					unpin()
				})
			}
			defer legCleanup()
			// Twin registration once (above); snapshot
			// pre-existing candidate ids per attempt
			// through the attempting account. When a
			// twin already overlaps, the landed claim
			// is suppressed regardless, so the snapshot
			// list call is skipped (round 33 low).
			if twin == nil {
				twin = acquireUploadTwin(uploadFolder, filename)
			}
			var landedSnap landedSnapshot
			if !twin.Overlapped() {
				landedSnap = snapshotLandedCandidates(ctx, svc, uploadFolder, filename, stagedSize)
			}
			driveLegStart := time.Now()
			twinClean = false
			legAttempts++
			tr = &touchReader{r: src, touch: progress, chunkSize: uploadChunkBytes}
			legUploaded, uerr := resumeUpload(uploadCtx, svc, gdrive.File{
				Name:    filename,
				Parents: []string{uploadFolder},
			}, tr, mimeType, "id, name, size, webContentLink", progress)
			legCleanup()
			if uerr == nil {
				uploaded = legUploaded
				twinClean = true
				break
			}
			ambiguous := isAmbiguousDriveUploadError(uerr)
			if ambiguous || isQuotaExceeded(uerr) {
				pool.InvalidateQuota(target.email)
			}
			pool.HandleAuthError(target.stamp, uerr)
			if ambiguous {
				if landed := lookupLandedUploadGated(context.WithoutCancel(ctx), svc,
					uploadFolder, filename, stagedSize,
					driveLegStart.Add(-landedUploadClockSkew), landedSnap, twin); landed != nil {
					log.Printf("[Upload] Drive leg errored (%s) but '%s' landed as %s; treating as success",
						logErrStatus(uerr), logRef(filename), logRef(landed.Id))
					uploaded = landed
				}
			}
			if !ambiguous || uploaded != nil {
				twinClean = true
			}
			if uploaded != nil {
				break
			}
			if legAttempts >= uploadLegMaxAttempts || ambiguous ||
				!isDefinitiveQuotaAuthUploadError(uerr) || ctx.Err() != nil {
				removeTmp()
				log.Printf("[Upload] Google Drive upload failed: %s", logErrStatus(uerr))
				fail(http.StatusBadGateway, "Failed to upload the file to Google Drive.")
				return
			}
			// Definitive quota/auth refusal: claim the
			// staged bytes on another account and retry
			// the leg (same twin registration).
			legTried[target.email] = true
			log.Printf("[Upload] Drive leg definitively refused on %s (%s); retrying on another account", logRef(target.email), logErrStatus(uerr))
			if !pickNextLegAccount() {
				removeTmp()
				log.Printf("[Upload] Google Drive upload failed (no other account fits): %s", logErrStatus(uerr))
				fail(http.StatusBadGateway, "Failed to upload the file to Google Drive.")
				return
			}
		}

		// Round 13 M1 post-leg recheck: a delete claim on the
		// destination (or an ancestor) that registered during
		// the leg despite the in-flight registry — e.g. the
		// destination folder was invisible to enumeration, so
		// its claim never conflicted — must not turn this into
		// a success report for a file about to be deleted with
		// the tree. Clean the landed file up and report the
		// conflict honestly. Detached + bounded so a client
		// disconnect does not skip the cleanup. An uncertain
		// recheck keeps the file (it did land; failing here
		// would invite a duplicate retry) and is logged.
		{
			recheckCtx, recheckCancel := context.WithTimeout(context.WithoutCancel(ctx), driveCallTimeout)
			blocked, berr := folderDeleteBlocks(recheckCtx, pool, svc, stamp, uploadFolder)
			recheckCancel()
			if berr != nil {
				log.Printf("[Upload] post-leg delete-registry recheck uncertain for %s: %s", logRef(uploadFolder), logErrStatus(berr))
			} else if blocked && waitDeleteClaimRelease(ctx, cfg, pool, svc, stamp, uploadFolder) {
				// Round 14 M7: the racing delete aborted on
				// this upload's destination registration
				// (snapshot conflict) and released its
				// claims; the destination verified fresh
				// still in the archive. Keep the landed file
				// and report success instead of double-
				// aborting (upload cleanup + delete 409).
				log.Printf("[Upload] destination %s delete claim released after leg; landed file %s kept", logRef(uploadFolder), logRef(uploaded.Id))
			} else if blocked {
				// Separate budget: the recheck walk may have
				// consumed most of its own.
				delCtx, delCancel := context.WithTimeout(context.WithoutCancel(ctx), driveCallTimeout)
				delErr := svc.Files.Delete(uploaded.Id).SupportsAllDrives(true).Context(delCtx).Do()
				delCancel()
				pool.InvalidateQuota(target.email)
				removeTmp()
				if delErr != nil && driveErrorStatus(delErr) != http.StatusNotFound {
					pool.HandleAuthError(target.stamp, delErr)
					log.Printf("[Upload] destination %s claimed by delete during leg; cleanup of %s failed: %s",
						logRef(uploadFolder), logRef(uploaded.Id), logErrStatus(delErr))
					auditLog(cfg, "upload_delete_conflict_cleanup_failed", filename+" -> "+target.email)
					fail(http.StatusConflict, "The destination folder started being deleted during the upload, and the uploaded file could not be removed. It may be deleted with the folder.")
					return
				}
				pool.AncestryDelete(uploaded.Id)
				pool.MetaDelete(uploaded.Id)
				drive.FindCacheDelete(uploaded.Id)
				log.Printf("[Upload] destination %s claimed by delete during leg; removed landed file %s", logRef(uploadFolder), logRef(uploaded.Id))
				auditLog(cfg, "upload_delete_conflict", filename+" -> "+target.email)
				fail(http.StatusConflict, "The destination folder started being deleted during the upload, so the uploaded file was removed. Try again shortly.")
				return
			}
		}

		// Account the uploaded bytes against the cached quota now, so
		// the next upload does not see pre-upload free space.
		uploadedBytes := stagedSize
		if uploaded.Size > uploadedBytes {
			uploadedBytes = uploaded.Size
		}
		// Release the reservation and adjust the cached quota in
		// one atomic step: adjusting while the reservation still
		// counted would double-count these bytes in account
		// selection until the handler returned. The deferred
		// Release above is then an idempotent no-op.
		target.reservation.ReleaseAndAdjustQuota(uploadedBytes)
		pool.MarkInArchive(uploaded.Id)
		auditLog(cfg, "upload", filename+" -> "+target.email)
		removeTmp()
		log.Printf("[Upload] Finished '%s' (%d bytes) to %s", logRef(filename), stagedSize, logRef(target.email))
		succeed(uploadResponse{
			Status:      "success",
			AccountUsed: target.email,
			FileInfo: uploadFileInfo{
				ID:             uploaded.Id,
				Name:           uploaded.Name,
				Size:           uploaded.Size,
				WebContentLink: uploaded.WebContentLink,
			},
		})
	})
}

type uploadFileInfo struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Size           int64  `json:"size"`
	WebContentLink string `json:"webContentLink"`
}

type uploadResponse struct {
	Status      string         `json:"status"`
	AccountUsed string         `json:"account_used"`
	FileInfo    uploadFileInfo `json:"file_info"`
}

// touchReader reports read progress (reservation heartbeat +
// Drive-leg idle watchdog) while the uploader pulls chunks.
//
// Round 34: the googleapi MediaBuffer reads a whole chunk
// into memory, then transfers it -- during the transfer the
// source reader is never touched and ProgressUpdater only
// fires on chunk ack, so a slow-but-progressing chunk
// transfer looked idle to the watchdog for its whole
// duration (worse at the new 4MiB chunk size). When a chunk
// boundary (or EOF: the final partial chunk) is delivered,
// a bounded grace ticker keeps touching the watchdog during
// that chunk's transfer, for at most
// uploadChunkTransferGrace; a genuinely stalled transfer
// still trips the watchdog once grace + idle timeout pass
// with no ack. The next Read (next chunk load) or Close
// stops the ticker.
type touchReader struct {
	r         io.Reader
	touch     func()
	chunkSize int64

	mu     sync.Mutex
	total  int64
	stop   chan struct{}
	closed bool
}

// uploadChunkTransferGrace bounds watchdog touches during
// one chunk transfer (see touchReader). Vars so tests can
// shrink them.
var (
	uploadChunkTransferGrace   = 4 * time.Minute
	uploadChunkGraceTouchEvery = 30 * time.Second
)

func (t *touchReader) Read(p []byte) (int, error) {
	t.stopGrace()
	n, err := t.r.Read(p)
	if n > 0 {
		t.mu.Lock()
		t.total += int64(n)
		total := t.total
		t.mu.Unlock()
		if t.touch != nil {
			t.touch()
		}
		if t.chunkSize > 0 && total%t.chunkSize == 0 && err == nil {
			t.startGrace()
		}
	}
	if err == io.EOF {
		t.mu.Lock()
		total := t.total
		t.mu.Unlock()
		if total > 0 {
			t.startGrace()
		}
	}
	return n, err
}

func (t *touchReader) startGrace() {
	if t.touch == nil {
		return
	}
	t.mu.Lock()
	if t.closed || t.stop != nil {
		t.mu.Unlock()
		return
	}
	stop := make(chan struct{})
	t.stop = stop
	t.mu.Unlock()
	go func() {
		deadline := time.Now().Add(uploadChunkTransferGrace)
		ticker := time.NewTicker(uploadChunkGraceTouchEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case now := <-ticker.C:
				if now.After(deadline) {
					return
				}
				t.touch()
			}
		}
	}()
}

func (t *touchReader) stopGrace() {
	t.mu.Lock()
	if t.stop != nil {
		close(t.stop)
		t.stop = nil
	}
	t.mu.Unlock()
}

// Close stops any grace ticker; called when the leg ends.
func (t *touchReader) Close() {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	t.stopGrace()
}

// uploadChunkBytes is the Drive leg chunk size (round 33
// M3, raised round 34): 4MiB instead of the library default
// 16MiB, so each in-flight upload pins ~4MiB of chunk buffer
// instead of 16MiB, while per-chunk RTT overhead (the 1MiB
// size was RTT-bound on fast links) drops 4x. The watchdog
// stays fed during a chunk transfer by touchReader's grace
// ticker, not by chunk acks alone. Files up to one chunk go
// as a single multipart request; larger files use a
// resumable session.
const uploadChunkBytes = 4 << 20

// uploadLegMaxAttempts bounds Drive-leg attempts across
// accounts for definitive quota/auth failures (round 33
// M4). A var so tests can shrink it.
var uploadLegMaxAttempts = 3

// resumeUpload sends the staged file to Drive with bounded
// chunk size and progress callbacks. Media+ChunkSize is
// required for the chunk size to take effect: the deprecated
// ResumableMedia path hardcodes the 16MiB default and
// ignores ChunkSize (verified against google.golang.org/api
// gensupport). ProgressUpdater fires after every acked
// chunk on the resumable path.
func resumeUpload(ctx context.Context, svc *gdrive.Service, meta gdrive.File, src io.Reader, mimeType, fields string, progress func()) (*gdrive.File, error) {
	call := svc.Files.Create(&meta).
		Fields(googleapi.Field(fields)).
		SupportsAllDrives(true).
		Context(ctx)
	call = call.Media(src,
		googleapi.ChunkSize(uploadChunkBytes),
		googleapi.ContentType(mimeType))
	if progress != nil {
		call = call.ProgressUpdater(func(curr, total int64) { progress() })
	}
	return call.Do()
}

// isDefinitiveQuotaAuthUploadError reports Drive-leg failures
// that definitively landed nothing AND may succeed on
// another pooled account (round 33 M4): storage quota
// exceeded, dead/insufficient auth. Other definitive 4xx
// (bad request, destination permission) would fail the same
// way everywhere or are judged by the fresh destination
// check, so they do not retry.
func isDefinitiveQuotaAuthUploadError(err error) bool {
	if err == nil || isAmbiguousDriveUploadError(err) {
		return false
	}
	if isQuotaExceeded(err) {
		return true
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) {
		if gerr.Code == http.StatusUnauthorized {
			return true
		}
		if gerr.Code == http.StatusForbidden {
			for _, e := range gerr.Errors {
				switch e.Reason {
				case "authError", "insufficientPermissions",
					"insufficientFilePermissions":
					return true
				}
			}
		}
	}
	return false
}

// Active staging temp registry (round 33 low): the periodic
// stale-temp cleanup must never delete a file an in-flight
// upload still owns, however old its mtime (a progressing
// Drive leg does not refresh mtime).
var uploadTempRegistry = struct {
	sync.Mutex
	paths map[string]int
}{paths: map[string]int{}}

func registerUploadTemp(path string) {
	uploadTempRegistry.Lock()
	uploadTempRegistry.paths[filepath.Clean(path)]++
	uploadTempRegistry.Unlock()
}

func unregisterUploadTemp(path string) {
	uploadTempRegistry.Lock()
	key := filepath.Clean(path)
	if uploadTempRegistry.paths[key] <= 1 {
		delete(uploadTempRegistry.paths, key)
	} else {
		uploadTempRegistry.paths[key]--
	}
	uploadTempRegistry.Unlock()
}

// UploadTempActive reports whether path is an in-flight
// upload's staging file (server stale-temp cleanup guard).
func UploadTempActive(path string) bool {
	uploadTempRegistry.Lock()
	defer uploadTempRegistry.Unlock()
	return uploadTempRegistry.paths[filepath.Clean(path)] > 0
}

// isQuotaExceeded detects Drive's storageQuotaExceeded (403).
func isQuotaExceeded(err error) bool {
	var gerr *googleapi.Error
	if errors.As(err, &gerr) {
		if gerr.Code == http.StatusForbidden {
			for _, e := range gerr.Errors {
				if e.Reason == "storageQuotaExceeded" {
					return true
				}
			}
		}
		return strings.Contains(gerr.Message, "storageQuotaExceeded")
	}
	return strings.Contains(err.Error(), "storageQuotaExceeded")
}

// isAmbiguousDriveUploadError reports whether a Drive-leg error
// leaves it unknown whether the file landed (round 10): network
// failures, context cancellation (watchdog stall / client
// disconnect after the final chunk), 408/429, and 5xx. A
// definitive 4xx rejection (bad request, auth, quota, not
// found) means Google refused the upload and nothing landed.
func isAmbiguousDriveUploadError(err error) bool {
	if err == nil {
		return false
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) && gerr.Code != 0 {
		// 308 Resume Incomplete (round 33): the chunk
		// may have been received; on the multipart path
		// it surfaces as a googleapi error instead of
		// the resumable client's plain error, and must
		// stay ambiguous (landed lookup, no blind retry).
		return gerr.Code == http.StatusRequestTimeout ||
			gerr.Code == http.StatusTooManyRequests ||
			gerr.Code == http.StatusPermanentRedirect ||
			gerr.Code >= 500
	}
	return true
}

// uploadPostLegClaimWait bounds how long the post-leg recheck
// waits for a racing delete claim to release (round 14 M7).
// The double-abort case resolves in seconds (the delete hits
// the destination snapshot conflict during enumeration and
// aborts); a delete genuinely proceeding through the tree
// holds claims for minutes, and waiting longer would only
// delay the honest 409 + cleanup. A var so tests can shrink it.
var uploadPostLegClaimWait = 30 * time.Second

// waitDeleteClaimRelease polls (generation-gated, so the
// ancestor walk only re-runs when the registry actually
// changed) until uploadFolder is no longer delete-blocked,
// then verifies the destination fresh. True only when the
// claim released AND the destination is still a live archive
// folder — the landed file may be kept. Registration is held
// by the caller throughout, so no new delete can claim the
// destination in the gap.
func waitDeleteClaimRelease(ctx context.Context, cfg *config.Config, pool *drive.Pool, svc *gdrive.Service, stamp drive.HealthStamp, uploadFolder string) bool {
	// ONE shared deadline for the whole wait (round 33
	// low): poll checks and the final fresh verify each
	// previously got their own driveCallTimeout on top of
	// uploadPostLegClaimWait, stacking to ~3x the budget.
	deadline := time.Now().Add(uploadPostLegClaimWait)
	remaining := func() time.Duration {
		if d := time.Until(deadline); d > 0 {
			return d
		}
		return 0
	}
	gen := deleteRegistryGeneration()
	for time.Now().Before(deadline) {
		if deleteClaimCount.Load() == 0 {
			break
		}
		if deleteRegistryGeneration() != gen {
			gen = deleteRegistryGeneration()
			checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), remaining())
			blocked, err := folderDeleteBlocks(checkCtx, pool, svc, stamp, uploadFolder)
			cancel()
			if err == nil && !blocked {
				break
			}
		}
		wait := 250 * time.Millisecond
		if rem := remaining(); rem < wait {
			wait = rem
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			// Client gone: still bounded by deadline; keep
			// waiting detached so accounting stays honest.
			time.Sleep(wait)
		}
	}
	if deleteClaimCount.Load() != 0 {
		if remaining() <= 0 {
			return false
		}
		checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), remaining())
		blocked, err := folderDeleteBlocks(checkCtx, pool, svc, stamp, uploadFolder)
		cancel()
		if err != nil || blocked {
			return false
		}
	}
	if remaining() <= 0 {
		return false
	}
	// Destination must still verify fresh (not trashed/moved
	// out/deleted by the racing operation).
	verifyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), remaining())
	defer cancel()
	_, _, ok := checkDestFolderFresh(verifyCtx, cfg, pool, svc, uploadFolder, stamp)
	return ok
}

// landedUploadClockSkew is how far before the Drive leg start a
// createdTime may fall and still count as this upload's file
// (server clock vs Google's). Round 11: the pre-leg id snapshot
// is the primary guard against claiming a pre-existing twin,
// so the skew only needs to cover clock disagreement — the old
// 2-minute window is exactly what let a just-created twin be
// claimed.
const landedUploadClockSkew = 30 * time.Second

// landedUploadLookupDelay separates the two landed-upload list
// attempts (Drive list visibility can lag creation briefly) and
// the one transient-error retry of a single list call. A var so
// tests can shrink it.
var landedUploadLookupDelay = 750 * time.Millisecond

// landedUploadLookupTimeout bounds the whole landed-upload
// lookup (both attempts), so a dead Drive leg does not stack a
// second long hang on the error path.
const landedUploadLookupTimeout = 15 * time.Second

// landedSnapshotTimeout bounds the pre-leg candidate snapshot.
// A var so tests can shrink it.
var landedSnapshotTimeout = 10 * time.Second

// landedListMaxPages bounds pagination of the exact-name
// candidate list (100/page): 2000 same-name files in one folder
// is far past plausible, and hitting the cap with a
// nextPageToken remaining means "incomplete" — never a proven
// snapshot/lookup (round 11: previously PageSize(10) with no
// pagination could miss the real file, or claim one while a
// second candidate sat on the next page).
const landedListMaxPages = 20

// landedCandidateMatch reports whether f is a parent + exact
// name + exact size candidate (trashed files and folders never
// match). createdTime is judged separately by pickLandedUpload.
func landedCandidateMatch(f *gdrive.File, parent, name string, size int64) bool {
	if f == nil || f.Id == "" || f.Trashed ||
		f.Name != name || f.Size != size ||
		f.MimeType == drive.FolderMimeType {
		return false
	}
	for _, p := range f.Parents {
		if p == parent {
			return true
		}
	}
	return false
}

// listLandedCandidates paginates the exact-name candidate list
// fully (bounded by landedListMaxPages). complete=false means
// a nextPageToken remained past the cap, so the candidate set
// is not fully known. Each page call is retried once on a
// transient error (network / 408 / 429 / 5xx — the same
// classification as an ambiguous upload error); a definitive
// 4xx is returned immediately.
// idsOnly (the pre-leg snapshot) requests just ids: the query
// already filters parent+name+trashed, and a superset of
// pre-existing ids is a safe exclusion set (a landed file's id
// is new either way), so the snapshot every upload pays for
// skips decoding full candidate metadata (performance pass).
func listLandedCandidates(ctx context.Context, svc *gdrive.Service, parent, name string, size int64, idsOnly bool) (candidates []*gdrive.File, complete bool, err error) {
	query := "'" + escapeDriveQueryValue(parent) + "' in parents" +
		" and name = '" + escapeDriveQueryValue(name) + "'" +
		" and trashed = false"
	fields := "nextPageToken, files(id, name, size, webContentLink, parents, trashed, mimeType, createdTime)"
	if idsOnly {
		fields = "nextPageToken, files(id)"
	}
	pageToken := ""
	seen := map[string]struct{}{}
	for page := 0; page < landedListMaxPages; page++ {
		var list *gdrive.FileList
		for attempt := 0; ; attempt++ {
			call := svc.Files.List().Q(query).PageSize(100).
				Fields(googleapi.Field(fields)).
				SupportsAllDrives(true).
				IncludeItemsFromAllDrives(true).
				Context(ctx)
			if pageToken != "" {
				call = call.PageToken(pageToken)
			}
			list, err = call.Do()
			if err == nil {
				break
			}
			if attempt > 0 || !isAmbiguousDriveUploadError(err) || ctx.Err() != nil {
				return nil, false, err
			}
			select {
			case <-time.After(landedUploadLookupDelay):
			case <-ctx.Done():
				return nil, false, ctx.Err()
			}
		}
		for _, f := range list.Files {
			if f == nil || f.Id == "" {
				continue
			}
			// Dedupe by id (round 13 low): overlapping pages
			// can repeat an entry, and a duplicated candidate
			// otherwise reads as two ambiguous matches.
			if _, dup := seen[f.Id]; dup {
				continue
			}
			if idsOnly || landedCandidateMatch(f, parent, name, size) {
				seen[f.Id] = struct{}{}
				candidates = append(candidates, f)
			}
		}
		if list.NextPageToken == "" {
			return candidates, true, nil
		}
		pageToken = list.NextPageToken
	}
	return candidates, false, nil
}

// landedSnapshot is the set of candidate ids that already
// existed before the Drive leg. complete=false (list error or
// pagination cap) means newness cannot be proven, so no landed
// claim may be made from it.
type landedSnapshot struct {
	ids      map[string]struct{}
	complete bool
}

// uploadTwinRegistry tracks in-flight Drive legs by
// parent+name (round 12 M3). overlapped is sticky for the
// entry's lifetime: if a second same-name leg starts while the
// first runs, neither may make a landed claim, because each
// one's file is a new id in the other's leg window.
//
// Round 13 M6: release leaves a short tombstone instead of
// deleting the entry. A leg that starts within the tombstone
// window after a same-name leg released is poisoned too: the
// earlier file may not have been visible in its pre-leg
// snapshot yet (list-visibility lag), so it could surface
// during the new leg and be claimed as the new upload's.
// Tombstones make the registry size-aware (low): entries are
// capped, expired tombstones pruned on acquire; active
// entries and young tombstones are never evicted (round
// 39). Round 42 low: the cap is HARD -- past it a new key
// gets a detached, already-overlapped handle instead of
// growing the registry without bound for the whole TTL
// window (sequential distinct-name uploads each left a
// tombstone, so "bounded by concurrency x TTL" was false),
// and the prune scan is throttled instead of running O(n)
// on every new key while full. A detached leg poisons
// landed claims globally while it runs and for one TTL
// after it releases, because its same-name successor
// cannot be told apart from any other new key -- the
// claim suppression is the safe direction, and it only
// ever engages past 1024 distinct parent+name legs inside
// one TTL window. The key is a struct (no string-concat
// allocation) and the handle is one small allocation
// instead of two closures (performance pass).
type uploadTwinKey struct{ parent, name string }

var uploadTwinRegistry = struct {
	sync.Mutex
	byKey map[uploadTwinKey]*uploadTwinEntry
	// lastPrune throttles the O(n) expired-tombstone
	// scan while the registry is full (round 42 low).
	lastPrune time.Time
	// detachedActive counts legs running past the hard
	// cap; poisonUntil is when the last detached leg's
	// tombstone window ends (round 42 low).
	detachedActive int
	poisonUntil    time.Time
}{byKey: map[uploadTwinKey]*uploadTwinEntry{}}

type uploadTwinEntry struct {
	count      int
	overlapped bool
	releasedAt time.Time // when count last reached 0 (tombstone start)
	// poisoned is sticky OR-accumulated across every release
	// of this entry generation (round 14 M4): previously the
	// LAST releaser overwrote overlapped, so an ambiguous leg
	// releasing first followed by a clean leg left a clean
	// tombstone and a successor could claim the ambiguous
	// leg's file. Only expiry (acquire past the tombstone)
	// clears it.
	poisoned bool
}

// uploadTwinTombstoneTTL is how long a released leg poisons a
// same parent+name successor. Round 14 M5: it must cover the
// landed-claim window a successor judges candidates by —
// clock skew (30s) plus the lookup window (15s) — because a
// predecessor file not yet list-visible in the successor's
// pre-leg snapshot can surface during its leg with a
// createdTime inside that window and be claimed as the
// successor's. The old 10s clean tombstone was shorter than
// the skew alone. It only suppresses the ambiguous-error
// landed claim, never the upload itself. A var so tests can
// shrink it.
var uploadTwinTombstoneTTL = landedUploadClockSkew + landedUploadLookupTimeout + 5*time.Second

// uploadTwinRegistryMax caps retained entries (active +
// tombstones), hard (round 42 low). A var so tests can
// shrink it.
var uploadTwinRegistryMax = 1024

// uploadTwinPruneInterval throttles the expired-
// tombstone scan while the registry is full (round 42
// low): previously every new key at the cap paid an
// O(n) scan that deleted nothing while all tombstones
// were young, O(n^2) over a TTL window of distinct
// names. A var so tests can shrink it.
var uploadTwinPruneInterval = time.Second

type uploadTwinHandle struct {
	key   uploadTwinKey
	entry *uploadTwinEntry
	once  sync.Once
	// detached: past the hard cap, not retained in the
	// registry (round 42 low); overlapped from birth.
	detached bool
}

// acquireUploadTwin registers a Drive leg for parent+name.
func acquireUploadTwin(parent, name string) *uploadTwinHandle {
	key := uploadTwinKey{parent: parent, name: name}
	now := time.Now()
	uploadTwinRegistry.Lock()
	entry, ok := uploadTwinRegistry.byKey[key]
	if !ok {
		if len(uploadTwinRegistry.byKey) >= uploadTwinRegistryMax &&
			now.Sub(uploadTwinRegistry.lastPrune) >= uploadTwinPruneInterval {
			uploadTwinRegistry.lastPrune = now
			pruneUploadTwinRegistryLocked(now)
		}
		if len(uploadTwinRegistry.byKey) >= uploadTwinRegistryMax {
			// Hard cap (round 42 low): retain nothing,
			// poison this leg's landed claim, and
			// poison every leg acquired while it runs
			// or within one TTL of its release (its
			// same-name successor is indistinguishable
			// from any other key once detached).
			uploadTwinRegistry.detachedActive++
			entry = &uploadTwinEntry{count: 1, overlapped: true, poisoned: true}
			uploadTwinRegistry.Unlock()
			return &uploadTwinHandle{key: key, entry: entry, detached: true}
		}
		entry = &uploadTwinEntry{}
		uploadTwinRegistry.byKey[key] = entry
	} else if entry.count == 0 {
		if entry.poisoned &&
			now.Sub(entry.releasedAt) < uploadTwinTombstoneTTL {
			// Successor inside a poisoned tombstone window:
			// the predecessor's file may surface mid-leg.
			entry.overlapped = true
		} else {
			entry.overlapped = false
			entry.poisoned = false
		}
	}
	entry.count++
	if entry.count > 1 {
		entry.overlapped = true
	}
	if uploadTwinRegistry.detachedActive > 0 ||
		now.Before(uploadTwinRegistry.poisonUntil) {
		entry.overlapped = true
	}
	uploadTwinRegistry.Unlock()
	return &uploadTwinHandle{key: key, entry: entry}
}

// pruneUploadTwinRegistryLocked removes expired
// tombstones. Caller holds the registry lock; the
// caller throttles it (uploadTwinPruneInterval) so a
// full registry does not pay the scan per new key.
func pruneUploadTwinRegistryLocked(now time.Time) {
	for key, entry := range uploadTwinRegistry.byKey {
		if entry.count == 0 && now.Sub(entry.releasedAt) >= uploadTwinTombstoneTTL {
			delete(uploadTwinRegistry.byKey, key)
		}
	}
	// Round 39 low: young tombstones are NEVER evicted
	// to make room, however full the registry is -- the
	// old oldest-first eviction dropped a tombstone
	// inside its TTL window, so a same-name successor
	// could make a landed claim on the predecessor's
	// not-yet-visible file. Round 42 low: instead of
	// growing past the cap, new keys go detached (see
	// acquireUploadTwin); only expired ones prune above.
}

// Overlapped reports whether any concurrent (or
// tombstone-window predecessor) same parent+name leg poisons
// this leg's landed claim.
func (h *uploadTwinHandle) Overlapped() bool {
	uploadTwinRegistry.Lock()
	defer uploadTwinRegistry.Unlock()
	return h.entry.overlapped
}

// Release unregisters the leg, leaving a POISONED tombstone:
// the leg ended ambiguously (its file may have landed unseen),
// so a same-name successor inside the tombstone window must
// not make a landed claim either.
func (h *uploadTwinHandle) Release() { h.release() }

// ReleaseClean unregisters a leg whose outcome is definitive
// (landed id known, definitive rejection, or landed file
// cleaned up). Round 14 M5: it poisons the tombstone too — a
// definitively landed predecessor file can still be invisible
// in a successor's pre-leg snapshot (list-visibility lag) and
// surface mid-leg inside the skew+lookup claim window. The
// distinction is kept at call sites for intent/logging; the
// tombstone behavior is identical.
func (h *uploadTwinHandle) ReleaseClean() { h.release() }

func (h *uploadTwinHandle) release() {
	h.once.Do(func() {
		uploadTwinRegistry.Lock()
		// Sticky OR (round 14 M4): never let a later clean
		// release overwrite an earlier ambiguous one.
		h.entry.poisoned = true
		h.entry.count--
		if h.entry.count == 0 {
			h.entry.releasedAt = time.Now()
			h.entry.overlapped = true
		}
		if h.detached {
			// Round 42 low: the detached leg leaves no
			// tombstone entry, so its successor window
			// is the global poison horizon instead.
			uploadTwinRegistry.detachedActive--
			if until := time.Now().Add(uploadTwinTombstoneTTL); until.After(uploadTwinRegistry.poisonUntil) {
				uploadTwinRegistry.poisonUntil = until
			}
		}
		uploadTwinRegistry.Unlock()
	})
}

// lookupLandedUploadGated is lookupLandedUpload suppressed when
// a concurrent same parent+name upload overlapped the leg
// (round 12 M3): the candidate could be the twin's file.
// Round 13 M6: overlapped is rechecked AFTER the lookup too —
// a twin starting during the lookup (its file surfacing in a
// later list attempt) poisons the claim just the same.
func lookupLandedUploadGated(ctx context.Context, svc *gdrive.Service, parent, name string, size int64, notBefore time.Time, snap landedSnapshot, twin *uploadTwinHandle) *gdrive.File {
	if twin != nil && twin.Overlapped() {
		log.Printf("[Upload] landed claim suppressed: concurrent same-name upload into %s", logRef(parent))
		return nil
	}
	landed := lookupLandedUpload(ctx, svc, parent, name, size, notBefore, snap)
	if landed != nil && twin != nil && twin.Overlapped() {
		log.Printf("[Upload] landed claim suppressed: same-name upload into %s started during lookup", logRef(parent))
		return nil
	}
	return landed
}

// snapshotLandedCandidates records the pre-existing candidate
// ids before the Drive leg (round 11 M4). Bounded by
// landedSnapshotTimeout; failure is logged and reported as an
// incomplete snapshot, never as an upload failure.
func snapshotLandedCandidates(ctx context.Context, svc *gdrive.Service, parent, name string, size int64) landedSnapshot {
	ctx, cancel := context.WithTimeout(ctx, landedSnapshotTimeout)
	defer cancel()
	candidates, complete, err := listLandedCandidates(ctx, svc, parent, name, size, true)
	if err != nil {
		log.Printf("[Upload] landed-upload snapshot failed (no landed claim possible): %s", logErrStatus(err))
		return landedSnapshot{}
	}
	snap := landedSnapshot{ids: make(map[string]struct{}, len(candidates)), complete: complete}
	for _, f := range candidates {
		snap.ids[f.Id] = struct{}{}
	}
	return snap
}

// pickLandedUpload returns the single NEW file (id not in
// exclude, the pre-leg snapshot) matching parent + exact name
// + exact size created at/after notBefore, or nil when there
// is no match or more than one (ambiguous: claiming either
// could report the wrong file id). An unparseable/missing
// createdTime never matches.
func pickLandedUpload(files []*gdrive.File, parent, name string, size int64, notBefore time.Time, exclude map[string]struct{}) *gdrive.File {
	var match *gdrive.File
	for _, f := range files {
		if !landedCandidateMatch(f, parent, name, size) {
			continue
		}
		if _, existed := exclude[f.Id]; existed {
			continue // pre-existing twin: never this upload's file
		}
		created, err := time.Parse(time.RFC3339Nano, f.CreatedTime)
		if err != nil || created.Before(notBefore) {
			continue
		}
		if match != nil {
			if match.Id == f.Id {
				continue // same file listed twice (page overlap)
			}
			return nil // two candidates: ambiguous, claim neither
		}
		match = f
	}
	return match
}

// lookupLandedUpload searches the destination folder for the
// file this upload may have landed despite the Drive-leg error.
// Only ids absent from the pre-leg snapshot can match, and an
// incomplete snapshot proves nothing (nil). Two attempts
// separated by landedUploadLookupDelay cover list-visibility
// lag; each list paginates fully and retries once on a
// transient error; a match found while pagination is
// incomplete (nextPageToken past the cap) is ambiguous, never
// a false success. The whole lookup is bounded by
// landedUploadLookupTimeout. Nil means "not proven landed" —
// the caller keeps the original error.
func lookupLandedUpload(ctx context.Context, svc *gdrive.Service, parent, name string, size int64, notBefore time.Time, snap landedSnapshot) *gdrive.File {
	if !snap.complete {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, landedUploadLookupTimeout)
	defer cancel()
	for attempt := 0; attempt < 2; attempt++ {
		if attempt > 0 {
			select {
			case <-time.After(landedUploadLookupDelay):
			case <-ctx.Done():
				return nil
			}
		}
		candidates, complete, err := listLandedCandidates(ctx, svc, parent, name, size, false)
		if err != nil {
			log.Printf("[Upload] landed-upload lookup failed: %s", logErrStatus(err))
			if !isAmbiguousDriveUploadError(err) {
				return nil // definitive: a second attempt cannot help
			}
			continue
		}
		landed := pickLandedUpload(candidates, parent, name, size, notBefore, snap.ids)
		if landed != nil && complete {
			return landed
		}
		if landed != nil && !complete {
			// A second candidate may sit past the page
			// cap: ambiguous, claim neither.
			log.Printf("[Upload] landed-upload lookup incomplete (page cap) with a candidate; not claiming")
			return nil
		}
		if !complete {
			return nil
		}
	}
	return nil
}

// baseName mirrors path.basename(): strips both / and \ components.
func baseName(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	if name == "" {
		name = "upload"
	}
	return name
}

// drainRest consumes the remaining multipart parts so the response
// already written reaches the client while it finishes its body (parity
// with busboy continuing after fail()).
//
// It runs synchronously in the handler: the previous background goroutine
// kept reading the request body after the handler returned, racing the
// server's connection teardown/reuse. It is strictly bounded — total
// bytes, part count, wall time, and a per-chunk idle read deadline —
// after which the handler returns and the server closes the connection
// with the unread remainder. The response is flushed first so the client
// sees the verdict even while its body is still draining.
//
// Round 9 H4: multipart.Part.Close() drains the part remainder
// UNBOUNDED (io.Copy to discard), and Reader.NextPart() calls
// Close on the current part — so neither may be called on a part
// that has not reached EOF within the drain budget. The old code
// bounded-drained a rejected part and then Close()d it, handing
// a hostile client an unbounded drain anyway. Now a part is only
// advanced past (NextPart/Close) once its EOF was observed inside
// the budget; otherwise draining stops, the handler returns, and
// the connection is closed by the server (Connection: close was
// set before the error response, and Go's own post-handler body
// drain is capped at 256KiB regardless).
func drainRest(r *http.Request, rc *http.ResponseController, mr *multipart.Reader) {
	drainRestFrom(r, rc, mr, nil)
}

// drainRestFrom is drainRest starting with an already-open part
// (nil when the previous part was fully consumed): the current
// part is bounded-drained first, and only if it reaches EOF are
// further parts touched.
func drainRestFrom(r *http.Request, rc *http.ResponseController, mr *multipart.Reader, current *multipart.Part) {
	// The response is already written; only the drain remains, so
	// the upload concurrency slot goes back now — a slow-draining
	// rejected upload must not starve real uploads.
	middleware.ReleaseSemaphore(r)
	// Extend the write deadline past the drain so the flushed
	// response cannot be cut off by the deadline fail() set, and
	// clear it before returning (below) so keep-alive is not left
	// with an expired/near-expired write deadline.
	_ = rc.SetWriteDeadline(time.Now().Add(drainRestTimeout + 30*time.Second))
	_ = rc.Flush()
	deadline := time.Now().Add(drainRestTimeout)
	var drained int64
	buf := make([]byte, 64<<10)
	// drainOne bounded-drains part within the shared budget and
	// reports whether its EOF was observed (only then may the
	// reader advance to the next part).
	drainOne := func(part *multipart.Part) bool {
		for drained < drainRestCapBytes && time.Now().Before(deadline) {
			_ = rc.SetReadDeadline(minTime(time.Now().Add(drainIdleTimeout), deadline))
			want := int64(len(buf))
			if rem := drainRestCapBytes - drained; rem < want {
				want = rem
			}
			n, rerr := part.Read(buf[:want])
			drained += int64(n)
			if rerr == io.EOF {
				return true
			}
			if rerr != nil {
				return false
			}
		}
		return false
	}
	if current != nil && !drainOne(current) {
		// Remainder unread: do NOT Close/NextPart (unbounded).
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
		return
	}
	for parts := 0; parts < drainRestMaxParts && drained < drainRestCapBytes && time.Now().Before(deadline); parts++ {
		_ = rc.SetReadDeadline(minTime(time.Now().Add(drainIdleTimeout), deadline))
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		if !drainOne(part) {
			break // unread remainder: abandon, never Close
		}
	}
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
