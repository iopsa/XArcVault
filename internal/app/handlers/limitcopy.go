package handlers

import (
	"io"
	"sync/atomic"
)

// limitWriter copies up to `limit` bytes; beyond that it keeps draining into
// discard counters but reports errExceeded once, mirroring busboy's file part
// 'limit' event (server.js:1366-1373).
type limitWriter struct {
	w       io.Writer
	written int64
	limit   int64
	exc     atomic.Bool
}

func (lw *limitWriter) Write(p []byte) (int, error) {
	n := int64(len(p))
	remaining := lw.limit - lw.written
	if n > remaining {
		if remaining > 0 {
			if _, err := lw.w.Write(p[:remaining]); err != nil {
				return int(remaining), err
			}
		}
		lw.written = lw.limit
		lw.exc.Store(true)
		return int(n), errExceeded
	}
	wn, err := lw.w.Write(p)
	lw.written += int64(wn)
	return wn, err
}

var errExceeded = &exceededError{}

type exceededError struct{}

func (e *exceededError) Error() string { return "file part exceeds the configured limit" }

// listenCopy streams the upload part into the temp file, flagging the first
// byte over the account/size limit (busboy fileSize limit equivalent).
func listenCopy(dst io.Writer, src io.Reader, limit int64) (int64, error) {
	if limit <= 0 {
		n, copyErr := io.Copy(dst, src)
		return n, ignoreEOF(copyErr)
	}
	lw := &limitWriter{w: dst, limit: limit}
	n, copyErr := io.Copy(lw, src)
	if lw.exc.Load() {
		return n, errExceeded
	}
	return n, ignoreEOF(copyErr)
}

func ignoreEOF(err error) error {
	if err == io.EOF {
		return nil
	}
	return err
}
