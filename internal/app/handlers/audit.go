package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/middleware"
)

// Audit log: append-only JSON lines next to the credentials, recording who
// did what in the single-admin panel (login, upload, delete, restore,
// settings). Best-effort — a failed audit write never blocks the action.
var auditMu sync.Mutex

// auditMaxBytes caps audit.log; past it the file rotates to audit.log.1
// (one generation kept) and a fresh file starts. A var so tests can shrink it.
var auditMaxBytes int64 = 5 << 20

type auditEntry struct {
	Time   string `json:"time"`
	Event  string `json:"event"`
	Detail string `json:"detail,omitempty"`
	IP     string `json:"ip,omitempty"`
}

func auditPath(cfg *config.Config) string {
	return filepath.Join(cfg.CredentialsDir(), "audit.log")
}

// Caps for audit fields: details often embed a client-supplied username or
// filename, which must not bloat (or log-inject into) the audit file.
const (
	auditMaxEventRunes  = 64
	auditMaxDetailRunes = 512
)

// clientIPForAudit is the unified client-IP resolver shared with
// rate limiting (middleware.ClientIP): CF-Connecting-IP first when TRUST_CF_CONNECTING_IP=1, then
// the rightmost X-Forwarded-For entry, trusted only from a loopback
// peer. Audit and limiter identities therefore never diverge.
func clientIPForAudit(r *http.Request) string {
	return middleware.ClientIP(r)
}

// auditLogReq is auditLog plus the client IP, for auth events
// (login, logout, step-up) where "from where" matters.
func auditLogReq(cfg *config.Config, r *http.Request, event, detail string) {
	auditLogEntry(cfg, event, detail, clientIPForAudit(r))
}

func auditLog(cfg *config.Config, event, detail string) {
	auditLogEntry(cfg, event, detail, "")
}

// Audit filesystem state cached under auditMu: every audit line
// used to pay MkdirAll (a stat per path component), a Stat for
// the rotation check, and an f.Stat for the mode check. The
// credentials dir, the log size, and the mode verdict only
// change through this package (rotation, clear) or a write
// error, so they are cached and invalidated at exactly those
// points. An open that fails ENOENT (dir removed externally)
// invalidates the dir cache and retries once through MkdirAll.
var (
	auditDirEnsured  string
	auditSizeKnown   bool
	auditSize        int64
	auditModeChecked bool
	// auditNeedsNewline is set when a write landed partially and
	// the repair newline could not be appended either: the file
	// ends mid-entry, so the next entry must be prefixed with a
	// newline or it would fuse onto the corrupt partial line
	// and be lost to the tail parser as well.
	auditNeedsNewline bool
)

// resetAuditCacheLocked forgets the cached size/mode state.
// Caller holds auditMu. Every caller is starting a fresh file
// generation (rotation, clear, dir recreated), so a pending
// repair newline for the old generation is dropped with it.
func resetAuditCacheLocked() {
	auditSizeKnown = false
	auditSize = 0
	auditModeChecked = false
	auditNeedsNewline = false
}

// auditLogEntry appends one entry and reports whether it landed.
// Most callers ignore the error (best-effort, see auditLog); the
// audit-clear handler surfaces it, because a clear whose
// audit_cleared record failed must not report plain success.
func auditLogEntry(cfg *config.Config, event, detail, ip string) error {
	auditMu.Lock()
	defer auditMu.Unlock()
	return auditLogEntryLocked(cfg, event, detail, ip)
}

// auditLogEntryLocked is auditLogEntry for a caller already
// holding auditMu (ClearAuditTrail holds it across the remove
// and the audit_cleared write, so no concurrent writer can land
// the fresh log's first entry — or rotate it — ahead of the
// clear record).
func auditLogEntryLocked(cfg *config.Config, event, detail, ip string) error {
	dir := cfg.CredentialsDir()
	if dir != auditDirEnsured {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			log.Printf("audit log mkdir failed: %v", err)
			return err
		}
		auditDirEnsured = dir
		resetAuditCacheLocked()
	}
	line, err := json.Marshal(auditEntry{
		Time:   time.Now().UTC().Format(time.RFC3339),
		Event:  truncateRunes(stripAuditUnsafe(event), auditMaxEventRunes),
		Detail: truncateRunes(stripAuditUnsafe(detail), auditMaxDetailRunes),
		IP:     ip,
	})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	prefixed := auditNeedsNewline
	if prefixed {
		// Terminate the previous partial entry first (see
		// auditNeedsNewline). Counted in the rotation size
		// below; stripped again if rotation starts a fresh
		// file, where the prefix would only be a blank line.
		line = append([]byte{'\n'}, line...)
	}
	rotateAuditIfNeeded(cfg, int64(len(line)))
	if prefixed && auditSizeKnown && auditSize == 0 && len(line) > 1 {
		line = line[1:]
	}
	f, err := os.OpenFile(auditPath(cfg), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil && errors.Is(err, os.ErrNotExist) {
		// The ensured dir vanished externally: recreate it
		// and retry once instead of dropping audit lines
		// until restart.
		auditDirEnsured = ""
		resetAuditCacheLocked()
		if len(line) > 1 && line[0] == '\n' {
			// Fresh dir, fresh file: the repair prefix for
			// the vanished generation is not needed.
			line = line[1:]
		}
		if merr := os.MkdirAll(dir, 0o700); merr == nil {
			auditDirEnsured = dir
			f, err = os.OpenFile(auditPath(cfg), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		}
	}
	if err != nil {
		log.Printf("audit log open failed: %v", err)
		return err
	}
	if !auditModeChecked {
		// Tighten a pre-existing audit.log that predates 0600
		// handling. Once per file generation: rotation/clear
		// reset the flag, and replacing the file requires
		// write access to the 0700 credentials dir.
		auditModeChecked = true
		if info, serr := f.Stat(); serr == nil && info.Mode().Perm()&0o077 != 0 {
			_ = f.Chmod(0o600)
		}
	}
	n, werr := f.Write(line)
	if werr == nil && n < len(line) {
		werr = io.ErrShortWrite
	}
	if werr != nil {
		log.Printf("audit log write failed: %v", werr)
		// Partial write: the true size is unknown, re-stat
		// on the next rotation check. The entry is lost
		// either way; what must not happen is the NEXT entry
		// fusing onto this unterminated partial line (the
		// tail parser would drop both). Append the missing
		// newline now if the disk allows it; if even that
		// fails, flag the next entry to prefix its own.
		auditSizeKnown = false
		if n > 0 {
			if _, rerr := f.Write([]byte{'\n'}); rerr == nil {
				auditNeedsNewline = false
			} else {
				auditNeedsNewline = true
			}
		}
		// n == 0: nothing landed, so a previously pending
		// repair newline is still owed (flag untouched).
		_ = f.Close()
		return fmt.Errorf("writing audit entry: %w", werr)
	}
	auditNeedsNewline = false
	if auditSizeKnown {
		auditSize += int64(n)
	}
	if cerr := f.Close(); cerr != nil {
		// The bytes were accepted by Write but the close
		// failed (e.g. NFS flush): do not claim the entry
		// landed, and re-stat the size next time.
		log.Printf("audit log close failed: %v", cerr)
		auditSizeKnown = false
		return cerr
	}
	return nil
}

// auditJournalHardCapFactor bounds audit.log growth while an
// import journal is pending recovery: rotation is deferred past
// the normal cap (below), but only up to this multiple of it.
const auditJournalHardCapFactor = 2

// rotateAuditIfNeeded moves audit.log to audit.log.1 when appending nextBytes
// would exceed the cap. Caller holds auditMu. Best-effort like the log itself.
func rotateAuditIfNeeded(cfg *config.Config, nextBytes int64) {
	if !auditSizeKnown {
		// First write of this generation (or after a write
		// error): one Stat seeds the cached size that
		// auditLogEntry then maintains incrementally.
		auditSize = 0
		if info, err := os.Stat(auditPath(cfg)); err == nil {
			auditSize = info.Size()
		}
		auditSizeKnown = true
	}
	capBytes := auditMaxBytes
	if cfg.JournalPending() {
		// Defer rotation while an import journal is pending
		// recovery: keep the trail of the interrupted state
		// in one file until restart resolves it. Deferral is
		// bounded, though — a journal left pending for weeks
		// (restart never happens) must not let audit.log grow
		// without limit and fill the disk. Past the hard cap
		// rotation proceeds as usual: the current generation
		// is preserved as audit.log.1 (only the older .1 is
		// dropped), so the most recent trail survives.
		capBytes = auditMaxBytes * auditJournalHardCapFactor
	}
	if auditSize+nextBytes <= capBytes {
		return
	}
	rotated := auditPath(cfg) + ".1"
	_ = os.Remove(rotated)
	if err := os.Rename(auditPath(cfg), rotated); err != nil {
		// Rotation failed: truncate in place so the size cap
		// still holds instead of growing without bound.
		log.Printf("audit log rotation failed (%v); truncating", err)
		if terr := os.Truncate(auditPath(cfg), 0); terr != nil {
			log.Printf("audit log truncate failed: %v", terr)
			auditSizeKnown = false
			return
		}
		auditSize = 0
		auditModeChecked = false
		auditNeedsNewline = false
		return
	}
	_ = os.Chmod(rotated, 0o600)
	auditSize = 0
	auditModeChecked = false
	auditNeedsNewline = false
}

// auditTailEntries returns the last `want` valid entries of one
// audit file, reading backwards from EOF in growing windows
// instead of scanning the whole (up to 5MiB) generation to show
// 100 rows. The window starts at 64KiB — a typical entry is a
// few hundred bytes, so 100 rows usually fit in the first read
// instead of always pulling 256KiB — and quadruples until it
// holds enough valid entries or reaches BOF, so sparse/corrupt
// lines still resolve correctly, just with more reads.
func auditTailEntries(f *os.File, want int) []auditEntry {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return nil
	}
	size := info.Size()
	window := int64(64 << 10)
	for {
		start := size - window
		if start < 0 {
			start = 0
		}
		buf := make([]byte, size-start)
		if _, err := f.ReadAt(buf, start); err != nil {
			return nil
		}
		lines := strings.Split(string(buf), "\n")
		if start > 0 && len(lines) > 0 {
			lines = lines[1:] // partial first line
		}
		var entries []auditEntry
		for _, line := range lines {
			if line == "" {
				continue
			}
			var e auditEntry
			if json.Unmarshal([]byte(line), &e) == nil {
				entries = append(entries, e)
			}
		}
		if len(entries) >= want || start == 0 {
			if len(entries) > want {
				entries = entries[len(entries)-want:]
			}
			return entries
		}
		window *= 4
	}
}

// AuditTrail returns the most recent audit entries, newest first.
func AuditTrail(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Snapshot under auditMu: open both generations while holding
		// the lock so the pair is consistent (a concurrent rotation
		// cannot duplicate or drop entries between the two opens).
		// The open file descriptors pin the inodes, so scanning and
		// writing the response happen outside the mutex — a slow
		// client or a large log must not block auditLog writers.
		auditMu.Lock()
		var files []*os.File
		for _, path := range []string{auditPath(cfg) + ".1", auditPath(cfg)} {
			if f, err := os.Open(path); err == nil {
				files = append(files, f)
			}
		}
		auditMu.Unlock()

		// Newest generation first: only fall back to the rotated
		// file for the shortfall, tail-reading each.
		var entries []auditEntry
		for i := len(files) - 1; i >= 0 && len(entries) < 100; i-- {
			tail := auditTailEntries(files[i], 100-len(entries))
			entries = append(tail, entries...)
		}
		for _, f := range files {
			f.Close()
		}
		if entries == nil {
			entries = []auditEntry{}
		}
		for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
			entries[i], entries[j] = entries[j], entries[i]
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"entries": entries})
	})
}

// ClearAuditTrail empties the audit log (both generations) at the
// admin's request from Settings. Login + a yes/no confirm in the
// panel are enough (user decision 2026-12-19: no step-up password/
// TOTP for clearing the log, same as file delete). Auth, the
// must-change gate, and the write rate limiter still apply at the
// route, and the clear itself is recorded as the first entry of
// the fresh log, with the client IP.
func ClearAuditTrail(cfg *config.Config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if journalPendingBlock(cfg, w) {
			return
		}
		unlockWrites := cfg.LockWrites()
		var releaseOnce sync.Once
		releaseWrites := func() { releaseOnce.Do(unlockWrites) }
		defer releaseWrites()
		// Recheck under the lock: an import holding it can mark
		// journal-pending while this queues — clearing after that
		// would erase the trail of a state recovery is about to
		// roll back.
		if journalPendingBlock(cfg, w) {
			return
		}
		// Session recheck under the same lock (M3): confirm-only
		// clearing means the session is the whole authorization,
		// so a session revoked/expired (or a must-change gate
		// flipped on) while this queued for LockWrites must
		// refuse here — route auth checked it before the queue,
		// which is exactly the window a revocation lands in.
		if !requireSessionStillValid(cfg, w, r) {
			return
		}
		// auditMu is held across BOTH the remove and the
		// audit_cleared write: releasing it in between let a
		// concurrent writer land the fresh log's first entry
		// ahead of the clear record — or, with a tiny cap,
		// rotate the fresh file before the record was written,
		// burying who cleared the trail in the older
		// generation. The write lock is likewise still held, so
		// a backup import queuing behind us cannot mark
		// journal-pending ahead of this entry, and a partial
		// clear never erases the trail without a record of who
		// did it (round 11 L1/L2). auditMu is separate from
		// LockWrites, so this cannot deadlock.
		auditMu.Lock()
		var clearErr error
		// Rotated generation first: if it cannot be removed the
		// main log is still there to record the partial clear in.
		for _, path := range []string{auditPath(cfg) + ".1", auditPath(cfg)} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && clearErr == nil {
				clearErr = err
			}
		}
		// The cached size/mode describe the removed files.
		resetAuditCacheLocked()
		detail := cfg.AdminUsername()
		if clearErr != nil {
			detail += " (partial: " + clearErr.Error() + ")"
		}
		recordErr := auditLogEntryLocked(cfg, "audit_cleared", detail, clientIPForAudit(r))
		auditMu.Unlock()
		releaseWrites()
		if clearErr != nil {
			log.Printf("clearing audit log: %v (record err: %v)", clearErr, recordErr)
			writeErr(w, http.StatusInternalServerError, "Failed to clear the audit log.")
			return
		}
		if recordErr != nil {
			// The trail is gone but its replacement record
			// did not land: reporting success would claim a
			// recorded clear that never happened. The clear
			// itself is idempotent, so a retry after fixing
			// the disk re-clears and records then.
			log.Printf("recording audit clear: %v", recordErr)
			writeErr(w, http.StatusInternalServerError,
				"The audit log was cleared, but recording the clear in the fresh log failed. Check the server log and disk, then clear again.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
}

// stripAuditUnsafe is stripControl plus C1 controls and Unicode
// Cf format characters (zero-width, bidi overrides, BOM): a
// hand-edited Cf account key reaching the audit detail (e.g.
// DeleteAccount of an invalid-email record) could visually spoof
// the entry in the panel/log. Filenames keep Cf (ZWJ is
// legitimate there), so this is audit-only.
func stripAuditUnsafe(s string) string {
	unsafe := func(r rune) bool {
		return r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.In(r, unicode.Cf)
	}
	// Fast path: ordinary details rebuild nothing.
	needs := false
	for _, r := range s {
		if unsafe(r) {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		if unsafe(r) {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}
