package handlers

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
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

// copyStaging streams src into dst through a stagingSink. onProgress fires
// after every chunk read (the caller resets the connection read deadline
// there, giving an idle-progress deadline rather than a total one).
func copyStaging(dst io.Writer, src io.Reader, limit int64, ensure func(target int64) error, onProgress func()) (int64, error) {
	sink := &stagingSink{dst: dst, limit: limit, ensure: ensure}
	buf := make([]byte, 256<<10)
	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			if onProgress != nil {
				onProgress()
			}
			if _, werr := sink.Write(buf[:n]); werr != nil {
				return sink.written, werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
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
// chunk arrives for idle. onProgress fires before each write (the caller
// resets the connection write deadline there). It returns the byte count
// so the caller can detect a short body against the promised length.
//
// Goroutine cleanup: the reader goroutine never blocks forever on send —
// returning closes done, unblocking its select — and a src that is an
// io.Closer is closed on return so a blocked Read wakes up. Callers that
// wrap the real body (LimitReader/NopCloser) must still close/cancel the
// underlying body themselves, as Download does.
func copyIdleProgress(dst io.Writer, src io.Reader, idle time.Duration, onProgress func()) (int64, error) {
	type chunk struct {
		buf []byte
		err error
	}
	ch := make(chan chunk, 1)
	done := make(chan struct{})
	defer close(done)
	if closer, ok := src.(io.Closer); ok {
		defer func() { _ = closer.Close() }()
	}
	go func() {
		for {
			buf := make([]byte, 256<<10)
			n, err := src.Read(buf)
			select {
			case ch <- chunk{buf: buf[:n], err: err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	timer := time.NewTimer(idle)
	defer timer.Stop()
	var written int64
	for {
		select {
		case c := <-ch:
			if len(c.buf) > 0 {
				if onProgress != nil {
					onProgress()
				}
				n, err := dst.Write(c.buf)
				written += int64(n)
				if err != nil {
					return written, err
				}
				if n != len(c.buf) {
					return written, io.ErrShortWrite
				}
			}
			if c.err != nil {
				if c.err == io.EOF {
					return written, nil
				}
				return written, c.err
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(idle)
		case <-timer.C:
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
