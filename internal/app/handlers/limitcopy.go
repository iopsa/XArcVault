package handlers

import (
	"errors"
	"io"
	"time"
)

// Sentinel staging/download failures, distinguished by the handlers to pick
// a status code without leaking internals to the client.
var (
	errExceeded      = errors.New("file part exceeds the configured limit")
	errReserveFailed = errors.New("storage reservation failed")
	errDiskFull      = errors.New("not enough local disk space to stage this upload")
	errIdleTimeout   = errors.New("transfer stalled: no progress within the idle deadline")
)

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
	if s.limit > 0 && s.written+int64(len(p)) > s.limit {
		allowed := s.limit - s.written
		if allowed > 0 {
			if s.ensure != nil {
				if err := s.ensure(s.written + allowed); err != nil {
					return 0, err
				}
			}
			if _, err := s.dst.Write(p[:allowed]); err != nil {
				return int(allowed), err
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

// copyIdleProgress copies src to dst, failing with errIdleTimeout when no
// chunk arrives for idle. onProgress fires before each write (the caller
// resets the connection write deadline there). The caller must close src /
// cancel its context on return so the reader goroutine can exit.
func copyIdleProgress(dst io.Writer, src io.Reader, idle time.Duration, onProgress func()) error {
	type chunk struct {
		buf []byte
		err error
	}
	ch := make(chan chunk, 1)
	go func() {
		for {
			buf := make([]byte, 256<<10)
			n, err := src.Read(buf)
			ch <- chunk{buf: buf[:n], err: err}
			if err != nil {
				return
			}
		}
	}()
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case c := <-ch:
			if len(c.buf) > 0 {
				if onProgress != nil {
					onProgress()
				}
				if _, err := dst.Write(c.buf); err != nil {
					return err
				}
			}
			if c.err != nil {
				if c.err == io.EOF {
					return nil
				}
				return c.err
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(idle)
		case <-timer.C:
			return errIdleTimeout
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
