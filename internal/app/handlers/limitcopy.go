package handlers

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// Sentinel staging/download failures, distinguished by the handlers to pick
// a status code without leaking internals to the client.
var (
	errExceeded      = errors.New("file part exceeds the configured limit")
	errReserveFailed = errors.New("storage reservation failed")
	errDiskFull      = errors.New("not enough local disk space to stage this upload")
	errIdleTimeout   = errors.New("transfer stalled: no progress within the idle deadline")
	// errStagingWrite wraps a failure writing the staging temp file
	// (as opposed to reading the client's multipart body): a server-side
	// fault, so handlers map it to 507/500, never the 400 used for a
	// malformed/aborted client upload (L9).
	errStagingWrite = errors.New("failed to write the staging file")
)

// isDiskFullErr reports whether err is an out-of-space / quota-exceeded
// write failure (ENOSPC/EDQUOT, plus the Windows ERROR_DISK_FULL /
// ERROR_HANDLE_DISK_FULL codes, which do not surface as ENOSPC there).
func isDiskFullErr(err error) bool {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return true
	}
	var errno syscall.Errno
	if runtime.GOOS == "windows" && errors.As(err, &errno) && (errno == 112 || errno == 39) {
		return true
	}
	return false
}

// stagingWriteStatus maps a staging failure to its HTTP status: 507 for
// out-of-space, 500 for any other staging write fault (EIO etc.), and
// ok=false when err is not a staging failure at all.
func stagingWriteStatus(err error) (status int, ok bool) {
	if isDiskFullErr(err) || errors.Is(err, errDiskFull) {
		return http.StatusInsufficientStorage, true
	}
	if errors.Is(err, errStagingWrite) {
		return http.StatusInternalServerError, true
	}
	return 0, false
}

// stagingSink writes the upload part to the temp file, enforcing the byte
// limit and asking ensure(target) to grow the quota reservation / verify
// local disk space BEFORE the bytes that need them are written.
type stagingSink struct {
	dst     io.Writer
	limit   int64 // 0 = unlimited
	written int64
	ensure  func(target int64) error
}

func (s *stagingSink) Write(p []byte) (int, error) {
	// Compare without adding: written+len(p) could overflow for a
	// limit near math.MaxInt64 (huge MAX_UPLOAD_BYTES, clamped in
	// config but not assumed here).
	if s.limit > 0 && int64(len(p)) > s.limit-s.written {
		allowed := s.limit - s.written
		if allowed > 0 {
			if s.ensure != nil {
				if err := s.ensure(s.written + allowed); err != nil {
					return 0, err
				}
			}
			if _, err := s.dst.Write(p[:allowed]); err != nil {
				return int(allowed), fmt.Errorf("%w: %w", errStagingWrite, err)
			}
			s.written = s.limit
		}
		return len(p), errExceeded
	}
	if s.ensure != nil {
		if err := s.ensure(s.written + int64(len(p))); err != nil {
			return 0, err
		}
	}
	wn, err := s.dst.Write(p)
	s.written += int64(wn)
	if err != nil {
		err = fmt.Errorf("%w: %w", errStagingWrite, err)
	}
	return wn, err
}

// copyStaging streams src into dst through a stagingSink. Reads
// from a multipart part arrive in ~4KiB chunks; writing each one
// straight to disk (with ensure/statfs/deadline work per chunk)
// capped staging at a few hundred MiB/s. A 256KiB bufio layer in
// front of the sink coalesces them: the sink (and its ensure
// quota/disk accounting) runs once per flush, still BEFORE the
// bytes it covers reach disk. onProgress (the read-deadline reset)
// is throttled by time — the idle deadline is minutes, resetting
// it per 4KiB chunk is pure syscall churn.
func copyStaging(dst io.Writer, src io.Reader, limit int64, ensure func(target int64) error, onProgress func()) (int64, error) {
	sink := &stagingSink{dst: dst, limit: limit, ensure: ensure}
	buffered := bufio.NewWriterSize(sink, 256<<10)
	buf := make([]byte, 256<<10)
	var lastProgress time.Time
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if onProgress != nil && time.Since(lastProgress) >= 5*time.Second {
				lastProgress = time.Now()
				onProgress()
			}
			if _, werr := buffered.Write(buf[:n]); werr != nil {
				return sink.written, werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				if ferr := buffered.Flush(); ferr != nil {
					return sink.written, ferr
				}
				return sink.written, nil
			}
			return sink.written, rerr
		}
	}
}

// listenCopy streams the upload part into the temp file, flagging the first
// byte over the account/size limit (busboy fileSize limit equivalent).
func listenCopy(dst io.Writer, src io.Reader, limit int64) (int64, error) {
	return copyStaging(dst, src, limit, nil, nil)
}

// errShortBody means the upstream body ended before the promised
// Content-Length: the client must not be left with a silently truncated
// file (or a hung keep-alive connection waiting for the rest).
var errShortBody = errors.New("upstream body shorter than promised content length")

// copyIdleProgress copies src to dst, failing with errIdleTimeout when no
// chunk arrives for idle. onProgress fires before writes, throttled
// (see below; the caller resets the connection write deadline
// there, which needs refreshing far less often than every 16KiB
// TLS record). It returns the byte count so the caller can detect
// a short body against the promised length.
//
// Goroutine cleanup: the reader goroutine never blocks forever on send —
// returning closes done, unblocking its select — and a src that is an
// io.Closer is closed on return so a blocked Read wakes up. Callers that
// wrap the real body (LimitReader/NopCloser) must still close/cancel the
// underlying body themselves, as Download does.
// downloadBufPool recycles the 256KiB copy buffers: allocating a
// fresh one per Read meant ~16x the download size in allocations
// when upstream chunks are TLS-record sized (16KiB).
var downloadBufPool = sync.Pool{
	New: func() interface{} {
		buf := make([]byte, 256<<10)
		return &buf
	},
}

func copyIdleProgress(dst io.Writer, src io.Reader, idle time.Duration, onProgress func()) (int64, error) {
	type chunk struct {
		buf *[]byte
		n   int
		err error
	}
	// Buffered so the reader can run a few chunks ahead instead
	// of lock-stepping with the writer on every TLS record; the
	// writer drains whatever is already queued as one batch
	// (one progress/deadline update and one idle-timer reset
	// per batch, not per chunk).
	ch := make(chan chunk, 8)
	done := make(chan struct{})
	defer close(done)
	if closer, ok := src.(io.Closer); ok {
		defer func() { _ = closer.Close() }()
	}
	go func() {
		for {
			buf := downloadBufPool.Get().(*[]byte)
			n, err := src.Read(*buf)
			select {
			case ch <- chunk{buf: buf, n: n, err: err}:
			case <-done:
				downloadBufPool.Put(buf)
				return
			}
			if err != nil {
				return
			}
		}
	}()
	timer := time.NewTimer(idle)
	defer timer.Stop()
	// Progress/deadline updates are throttled: onProgress is a
	// SetWriteDeadline syscall and the timer Stop/Reset is
	// runtime churn, both previously paid per 16KiB chunk. The
	// interval is capped at 1s (the caller's write deadline is
	// a full idle window, so refreshing it once a second is
	// ample) and scaled to idle/10 for short idle windows, so
	// a stall is still detected within ~idle of the last chunk.
	progressInterval := idle / 10
	if progressInterval > time.Second {
		progressInterval = time.Second
	}
	var written int64
	var lastProgress time.Time
	// lastActivity is the last chunk arrival / completed batch
	// write: the timer-fire case compares against it so a
	// throttled reset never turns into an early (or spurious,
	// after a long write) idle timeout.
	lastActivity := time.Now()
	for {
		select {
		case first := <-ch:
			// Coalesce: drain chunks the reader already
			// queued (never block waiting for more — a slow
			// stream must not be delayed) and write them as
			// one batch under a single progress update.
			batch := [8]chunk{first}
			count := 1
		drain:
			for count < len(batch) && batch[count-1].err == nil {
				select {
				case batch[count] = <-ch:
					count++
				default:
					break drain
				}
			}
			now := time.Now()
			lastActivity = now
			refresh := lastProgress.IsZero() || now.Sub(lastProgress) >= progressInterval
			if refresh {
				lastProgress = now
				if onProgress != nil {
					onProgress()
				}
			}
			for i := 0; i < count; i++ {
				c := batch[i]
				data := (*c.buf)[:c.n]
				if len(data) > 0 {
					n, err := dst.Write(data)
					written += int64(n)
					downloadBufPool.Put(c.buf)
					if err != nil || n != len(data) {
						// Return the unwritten
						// batch buffers to the pool.
						for j := i + 1; j < count; j++ {
							downloadBufPool.Put(batch[j].buf)
						}
						if err != nil {
							return written, err
						}
						return written, io.ErrShortWrite
					}
				} else {
					downloadBufPool.Put(c.buf)
				}
				if c.err != nil {
					if c.err == io.EOF {
						return written, nil
					}
					return written, c.err
				}
			}
			lastActivity = time.Now()
			// One idle-timer reset per batch, throttled with
			// the progress update: with chunks arriving
			// steadily the deadline still advances at least
			// every progressInterval. A timer that fires
			// between resets is re-armed for the remainder
			// in the timer case below, so detection stays
			// at ~idle after the last activity.
			if refresh {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(idle)
			}
		case <-timer.C:
			if remaining := idle - time.Since(lastActivity); remaining > 0 {
				timer.Reset(remaining)
				continue
			}
			return written, errIdleTimeout
		}
	}
}

// drainBounded discards at most maxBytes from r. Used instead of unbounded
// drains so a hostile or broken client cannot pin a goroutine/connection
// with an endless part; whatever remains simply closes the connection.
func drainBounded(r io.Reader, maxBytes int64) int64 {
	n, _ := io.Copy(io.Discard, io.LimitReader(r, maxBytes))
	return n
}
