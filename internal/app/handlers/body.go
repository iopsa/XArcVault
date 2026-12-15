package handlers

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// Body-read deadlines (round 18). The server deliberately has no
// whole-request ReadTimeout (it would kill multi-GB uploads and
// downloads), and the per-route MaxBytesReader caps only bound the
// body SIZE — a client trickling a small JSON/form body (or a
// backup import) one byte at a time could hold the handler, its
// rate-limiter slot and the connection indefinitely. Small-body
// routes therefore read under a total deadline (parseTextBody),
// and backup import — up to 5 MiB, so a slow-but-steady admin
// upload must survive — under an idle-progress deadline plus a
// total cap. Uploads already have their own idle deadline
// (uploadIdleTimeout); downloads set write deadlines.
//
// Vars, not consts, so tests can shrink them; production code
// never writes them.
var (
	// smallBodyReadTimeout bounds reading a whole parseTextBody
	// body (<=100 KiB JSON/form, a few KiB of multipart fields).
	smallBodyReadTimeout = 30 * time.Second
	// backupImportIdleTimeout bounds a stall while receiving the
	// backup file; steady progress resets it.
	backupImportIdleTimeout = 60 * time.Second
	// backupImportTotalTimeout bounds the whole backup receive,
	// so a byte-at-a-time trickle that keeps resetting the idle
	// deadline still ends (5 MiB in 5 minutes is ~17 KiB/s).
	backupImportTotalTimeout = 5 * time.Minute
)

// errBodyReadTimeout means the body did not arrive within its
// idle/total deadline.
var errBodyReadTimeout = errors.New("request body read timed out")

// setBodyReadDeadline arms the connection read deadline. It is a
// no-op where the ResponseWriter cannot carry one (httptest
// recorders, some middleware) — the byte caps still apply there.
func setBodyReadDeadline(w http.ResponseWriter, t time.Time) {
	_ = http.NewResponseController(w).SetReadDeadline(t)
}

// clearBodyReadDeadline disarms the deadline once the body is in:
// it is connection-scoped, so leaving it set could cut a later
// read on the keep-alive connection.
func clearBodyReadDeadline(w http.ResponseWriter) {
	setBodyReadDeadline(w, time.Time{})
}

// readBodyWithDeadlines reads up to limit bytes from r.Body under
// an idle-progress deadline (reset by every chunk that arrives)
// and a total deadline (never reset). Callers pass limit as the
// cap plus one sentinel byte, like io.LimitReader, and judge the
// length themselves. The deadline is cleared on return.
func readBodyWithDeadlines(w http.ResponseWriter, r *http.Request, limit int64, idle, total time.Duration) ([]byte, error) {
	defer clearBodyReadDeadline(w)
	totalDeadline := time.Now().Add(total)
	var buf bytes.Buffer
	if limit > 0 && limit < 64<<10 {
		buf.Grow(int(limit))
	}
	chunk := make([]byte, 32<<10)
	for int64(buf.Len()) < limit {
		now := time.Now()
		if !now.Before(totalDeadline) {
			return nil, errBodyReadTimeout
		}
		deadline := now.Add(idle)
		if deadline.After(totalDeadline) {
			deadline = totalDeadline
		}
		setBodyReadDeadline(w, deadline)
		want := chunk
		if remaining := limit - int64(buf.Len()); remaining < int64(len(want)) {
			want = want[:remaining]
		}
		n, err := r.Body.Read(want)
		if n > 0 {
			buf.Write(want[:n])
		}
		if err == io.EOF {
			return buf.Bytes(), nil
		}
		if err != nil {
			// The connection deadline firing surfaces as a
			// socket i/o timeout, not a distinct error.
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return nil, errBodyReadTimeout
			}
			return nil, err
		}
	}
	return buf.Bytes(), nil
}
