package middleware

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

// Slow-body guard (round 13 M1).
//
// The server has no whole-request ReadTimeout (it would kill
// multi-GB uploads/downloads), so a client that trickles a request
// body can pin a connection long after the response is decided:
// every early reject (401/403/429/404, CORS preflight, host/CSRF
// rejection, login with an unknown Content-Type, a GET/HEAD that
// carries a body it never reads) writes its response while the body
// is still arriving, and net/http then tries to drain the unread
// remainder (up to 256 KiB) before reusing the connection — a
// trickling sender holds the connection goroutine for as long as it
// cares to drip. Answering with Connection: close tells the client
// not to reuse the connection, but on its own it does not stop
// net/http's post-handler drain (verified against a real server:
// the response went out, the connection stayed pinned on the
// trickle). So when the handler returns with the body still
// unfinished, the guard also expires the connection read deadline:
// the server's drain/next-request read fails at once and it closes
// the connection right after flushing the complete response.
//
// guardSlowBody is the outermost layer in Wrap, ahead of every
// layer that can answer early. It tracks whether the request body
// reached EOF (or a terminal read error, or its full declared
// length was read — an exact-length read that never probes for EOF
// is complete on the wire) and, at the first final WriteHeader,
// forces Connection: close when it has not. A handler that reads
// the body fully before answering (login, settings, uploads) keeps
// keep-alive exactly as before; a handler that answers first and
// drains afterwards (upload rejection drain) already sets
// Connection: close itself, and the header is already on the wire
// by then either way.
//
// Requests that cannot carry body bytes on the wire (no body,
// http.NoBody, ContentLength 0) skip the guard entirely: zero
// allocation, zero interface wrapping, and the raw ResponseWriter
// (sendfile via io.ReaderFrom for static/downloads) reaches the
// handler untouched. Chunked bodies (ContentLength -1) and any
// declared length > 0 are guarded, whatever the method.
//
// The writer wrapper preserves the optional ResponseWriter
// interfaces handlers rely on: Flush/Hijack/Push delegate through
// http.ResponseController (which walks Unwrap), ReadFrom delegates
// to the underlying writer so io.Copy keeps its sendfile path, and
// Unwrap lets ResponseController reach read/write deadlines. The
// body wrapper is a plain io.ReadCloser (plus WriterTo when the
// underlying body offers it, so io.Copy from the body keeps its
// fast path); closing the body does NOT mark it done — only EOF, a
// terminal read error, or reading the full declared length does,
// so an abandoned-but-closed body still closes the connection.
type bodyGuard struct {
	done     atomic.Bool
	declared int64
	read     atomic.Int64
}

func guardSlowBody(w http.ResponseWriter, r *http.Request, next http.Handler) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		next.ServeHTTP(w, r)
		return
	}
	g := &bodyGuard{declared: r.ContentLength}
	r.Body = &trackedBody{rc: r.Body, g: g}
	gw := &guardWriter{ResponseWriter: w, g: g}
	next.ServeHTTP(gw, r)
	if !gw.wrote && !gw.hijacked && !g.done.Load() {
		// The handler returned without writing anything (or
		// after only an informational response): net/http is
		// about to send its implicit 200. Answer explicitly
		// first so the Connection: close the unfinished body
		// requires is announced on that response instead of
		// the connection just vanishing under it. A finished
		// body leaves the implicit 200 exactly as it was.
		gw.WriteHeader(http.StatusOK)
	}
	if !g.done.Load() && !gw.hijacked && gw.code != http.StatusSwitchingProtocols {
		// Body unfinished at handler return: kill the drain
		// (see above). The deadline is connection-scoped and
		// the connection is closing, so it needs no clearing.
		// Unsupported writers (httptest recorders, HTTP/2 —
		// whose streams have their own flow control) ignore it.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
}

type trackedBody struct {
	rc io.ReadCloser
	g  *bodyGuard
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 && b.g.declared > 0 && b.g.read.Add(int64(n)) >= b.g.declared {
		b.g.done.Store(true)
	}
	if err != nil {
		// EOF or a terminal error (truncation, MaxBytes cap,
		// deadline): the body stream is finished either way,
		// and a broken stream cannot be drained for reuse.
		b.g.done.Store(true)
	}
	return n, err
}

func (b *trackedBody) Close() error {
	return b.rc.Close()
}

// WriteTo preserves the underlying body's WriterTo fast path
// (io.Copy from the request body) while still accounting bytes.
func (b *trackedBody) WriteTo(w io.Writer) (int64, error) {
	wt, ok := b.rc.(io.WriterTo)
	if !ok {
		return io.Copy(w, struct{ io.Reader }{b})
	}
	n, err := wt.WriteTo(w)
	if n > 0 && b.g.declared > 0 && b.g.read.Add(n) >= b.g.declared {
		b.g.done.Store(true)
	}
	// A nil error means WriteTo consumed the body to EOF —
	// for a chunked body (no declared length to compare
	// against) that is the only completion signal, and
	// without it a fully-copied chunked upload was treated
	// as unfinished and lost keep-alive. Any other error
	// may be the destination writer failing mid-body (the
	// body then is unfinished and must close), so it does
	// not mark done unless the declared length was reached
	// above; a body-stream error loses only keep-alive on
	// an already-broken stream.
	if err == nil || err == io.EOF {
		b.g.done.Store(true)
	}
	return n, err
}

type guardWriter struct {
	http.ResponseWriter
	g        *bodyGuard
	wrote    bool
	code     int
	hijacked bool
}

func (w *guardWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols {
		// Informational response: headers are not final, the
		// body may still be read before the real answer.
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if !w.wrote {
		w.wrote = true
		w.code = code
		if code != http.StatusSwitchingProtocols && !w.g.done.Load() {
			w.Header().Set("Connection", "close")
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *guardWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

// ReadFrom keeps io.Copy on the underlying writer's sendfile path
// after applying the header decision an implicit 200 requires.
func (w *guardWriter) ReadFrom(src io.Reader) (int64, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return readFromDelegate(w.ResponseWriter, src)
}

func (w *guardWriter) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *guardWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		// The connection belongs to the hijacker now; the
		// post-handler drain kill must not touch it.
		w.hijacked = true
	}
	return conn, rw, err
}

func (w *guardWriter) Push(target string, opts *http.PushOptions) error {
	// ResponseController has no Push; walk the Unwrap chain.
	for rw := w.ResponseWriter; rw != nil; {
		if pusher, ok := rw.(http.Pusher); ok {
			return pusher.Push(target, opts)
		}
		uw, ok := rw.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		rw = uw.Unwrap()
	}
	return http.ErrNotSupported
}

// Unwrap lets http.ResponseController reach Flush/Hijack/deadlines
// on the underlying writer.
func (w *guardWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// readFromDelegate copies src to w through w's own ReaderFrom when
// it has one (sendfile), else a plain copy that hides ReadFrom so
// the fallback cannot recurse into the caller.
func readFromDelegate(w http.ResponseWriter, src io.Reader) (int64, error) {
	if rf, ok := w.(io.ReaderFrom); ok {
		return rf.ReadFrom(src)
	}
	return io.Copy(struct{ io.Writer }{w}, src)
}
