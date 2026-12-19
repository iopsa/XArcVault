// Package handlers implements the HTTP endpoints mirroring the original Node version:
// login (725-747), OAuth (750-865), storage (871-914), files (917-1042),
// download (1091-1248) and upload (1250-1436).
package handlers

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/middleware"

	"google.golang.org/api/googleapi"
)

const rootPlaceholder = "YOUR_SHARED_ROOT_FOLDER_ID_HERE"

// logRef renders a Drive id, filename or account email for
// the application log as a short hash (round 37 low): the
// log must never carry raw Drive ids, filenames or account
// emails, but a stable ref still lets an operator correlate
// lines about the same item/account. The audit log (a
// separate, access-controlled record) is unaffected.
func logRef(raw string) string {
	if raw == "" {
		return "ref:-"
	}
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("ref:%x", sum[:4])
}

// logErrStatus renders an error for the application log as
// status/reason/type only (round 37 low): upstream error
// text can embed Drive ids, filenames or account emails.
func logErrStatus(err error) string {
	if err == nil {
		return "-"
	}
	var gerr *googleapi.Error
	if ok := errors.As(err, &gerr); ok && gerr.Code != 0 {
		reason := ""
		for _, e := range gerr.Errors {
			if e.Reason != "" {
				reason = e.Reason
				break
			}
		}
		if reason != "" {
			return fmt.Sprintf("status %d %s", gerr.Code, reason)
		}
		return fmt.Sprintf("status %d", gerr.Code)
	}
	return fmt.Sprintf("%T", err)
}

// isValidDriveID implements isValidDriveId (length<=256, URL-safe).
// A byte scan instead of a regexp: this runs on every file/folder
// request and the alphabet is plain ASCII.
func isValidDriveID(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// escapeDriveQueryValue implements escapeDriveQueryValue.
func escapeDriveQueryValue(v string) string {
	s := strings.ReplaceAll(v, `\`, `\\`)
	return strings.ReplaceAll(s, `'`, `\'`)
}

// htmlEscaper is built once: strings.NewReplacer compiles a trie
// on every call, and escapeHTML runs on unauthenticated error
// pages (Express 404, OAuth callback).
var htmlEscaper = strings.NewReplacer(
	`&`, `&amp;`,
	`<`, `&lt;`,
	`>`, `&gt;`,
	`"`, `&quot;`,
	`'`, `&#39;`,
)

// escapeHTML implements escapeHtml (OAuth callback pages).
func escapeHTML(v string) string {
	return htmlEscaper.Replace(v)
}

// encodeURIComponent mirrors the JS builtin used by contentDisposition:
// [A-Za-z0-9\-_.!~*'()] pass through, every other byte is %XX.
// Byte scan with a no-allocation fast path for already-safe names
// (the common case) instead of a regexp replace.
func encodeURIComponent(s string) string {
	safe := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' ||
			c == '-' || c == '_' || c == '.' || c == '!' ||
			c == '~' || c == '*' || c == '\'' || c == '(' || c == ')'
	}
	needs := false
	for i := 0; i < len(s); i++ {
		if !safe(s[i]) {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	var sb strings.Builder
	sb.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		if safe(s[i]) {
			sb.WriteByte(s[i])
		} else {
			sb.WriteByte('%')
			sb.WriteByte(upperHex(s[i] >> 4))
			sb.WriteByte(upperHex(s[i] & 0xF))
		}
	}
	return sb.String()
}

func upperHex(b byte) byte {
	if b < 10 {
		return '0' + b
	}
	return 'A' + b - 10
}

var formatBytesUnits = []string{"B", "KB", "MB", "GB", "TB"}

// formatBytes implements formatBytesServer (binary units, 1 decimal).
func formatBytes(n int64) string {
	if n <= 0 {
		return "unlimited"
	}
	units := formatBytesUnits
	f := float64(n)
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

// contentDisposition implements contentDisposition (RFC 6266/5987).
func contentDisposition(filename string) string {
	var sb strings.Builder
	for _, r := range filename {
		if r >= 0x20 && r <= 0x7e && r != '"' && r != '\\' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	return fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, sb.String(), encodeURIComponent(filename))
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// byteRange mirrors parseRange(); prev=true when a header was provided.
type byteRange struct {
	start, end int64
}

// parseRange parses a single-range Range header (round 33
// low, RFC 9110 §14.2): present=true with rng set for a
// satisfiable range; invalid=true ONLY for a syntactically
// valid range that cannot be satisfied (416). A syntactically
// invalid header (wrong unit, malformed numbers, end before
// start, zero suffix) is IGNORED — present=false,
// invalid=false, serve the full body with 200 — instead of
// the old blanket 416. Overflow clamps: a huge end clamps to
// the last byte, a huge suffix to the whole file, and a huge
// start is simply unsatisfiable.
func parseRange(header string, total int64) (rng byteRange, present, invalid bool) {
	if header == "" {
		return
	}
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < len("bytes=") || !strings.EqualFold(trimmed[:len("bytes=")], "bytes=") {
		return // unknown range unit: ignore
	}
	rest := trimmed[len("bytes="):]
	rawStart, rawEnd, ok := strings.Cut(rest, "-")
	if !ok || !allDigits(rawStart) || !allDigits(rawEnd) ||
		(rawStart == "" && rawEnd == "") {
		return // malformed: ignore
	}
	// parseClamped parses a digit string, clamping overflow
	// to math.MaxInt64 instead of erroring.
	parseClamped := func(raw string) int64 {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return math.MaxInt64
		}
		return n
	}
	if rawStart == "" {
		// Suffix range: last N bytes ("bytes=-500").
		suffixLen := parseClamped(rawEnd)
		if suffixLen <= 0 {
			return // zero suffix: invalid range-set, ignore
		}
		if total <= 0 {
			invalid = true
			return
		}
		start := total - suffixLen
		if start < 0 {
			start = 0
		}
		rng = byteRange{start: start, end: total - 1}
	} else {
		start := parseClamped(rawStart)
		if total <= 0 || start >= total {
			invalid = true // valid syntax, unsatisfiable
			return
		}
		end := total - 1
		if rawEnd != "" {
			end = parseClamped(rawEnd)
			if end < start {
				return // invalid range-set: ignore
			}
			if end > total-1 {
				end = total - 1
			}
		}
		rng = byteRange{start: start, end: end}
	}
	present = true
	return
}

// randomHex returns n random bytes as hex. Callers must handle the error:
// these values are OAuth state and CSP nonces, never predictable fallbacks.
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// jsonWriteTimeout bounds writing one JSON response. The server
// has no global WriteTimeout (it would kill multi-GB transfers),
// so without a per-write deadline a client that stops reading
// pins the handler goroutine and connection forever on even a
// tiny error body (M9). Every writeJSON payload is small (the
// largest is the 100-entry audit trail); 5s is ample and bounds
// how long a non-reading client can pin a caller that writes an
// error while holding LockWrites/accountGrantMu (round 9 M8:
// success paths already release locks before writing).
const jsonWriteTimeout = 5 * time.Second

// writeJSON mirrors res.json (Content-Type set by Express).
// Encoded to one buffer first: a single Write, no partial-body
// interleaving, and encode errors never truncate a live body.
func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{"detail":"Internal server error."}`)
		status = http.StatusInternalServerError
	}
	body = append(body, '\n')
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(jsonWriteTimeout))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// writeJSONNoEscape matches res.json but keeps field order stable via structs.
// json.NewEncoder already escapes HTML (< > &) like Express does.

// journalPendingBlock refuses a mutating request with 503 while
// a backup-import journal is pending recovery (config.
// MarkJournalPending): the next restart rolls config/tokens/
// service accounts back to the pre-import snapshot, so a
// mutation now would be silently undone or resurrected.
// Checked before step-up so no TOTP code is burned on a request
// that cannot apply. Returns true when it answered.
func journalPendingBlock(cfg *config.Config, w http.ResponseWriter) bool {
	if !cfg.JournalPending() {
		return false
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
		"detail": "A backup import journal is still pending recovery. Restart the server to run journal recovery before making changes.",
		"code":   "import_journal_pending",
	})
	return true
}

// writeErr writes {"detail":"..."} — the standard error envelope.
func writeErr(w http.ResponseWriter, status int, detail string) {
	writeJSON(w, status, map[string]string{"detail": detail})
}

// hostHeader returns the request host without port, lower-cased.
func hostHeader(r *http.Request) string {
	return middleware.HostOnly(r.Host)
}

// isLocalHost reports whether the host is a loopback/empty host, as
// opposed to a domain host under APP_DOMAIN. It must agree with
// middleware.IsLoopbackHost — including [::1] — so admin_domain_only
// cannot be bypassed by reaching the panel over IPv6 loopback.
func isLocalHost(host string) bool {
	if middleware.IsLoopbackHost(host) {
		return true
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil && ip.IsLoopback() {
		return true
	}
	return strings.HasSuffix(host, ".localhost")
}

// oauthURLHost parses the origin of a URL (used for /config.js).
func oauthURLHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// maxNameRunes caps file/folder names accepted from clients.
const maxNameRunes = 180

// sanitizeName strips control characters (C0 + DEL, which have no place in a
// Drive name and break headers/logs) and caps the length in runes. It does
// not trim: callers decide whether surrounding space is meaningful.
func sanitizeName(name string) string {
	return truncateRunes(stripControl(name), maxNameRunes)
}

// stripControl removes C0 + DEL control characters.
func stripControl(s string) string {
	// Fast path: most names/details carry no controls; return
	// the string untouched instead of rebuilding it rune by rune.
	needs := false
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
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
		if r < 0x20 || r == 0x7f {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// truncateRunes caps s at n runes (audit details, usernames).
// Scans rune boundaries instead of materializing []rune(s) —
// audit details run through here on every log line.
func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == n {
			return s[:i]
		}
		count++
	}
	return s
}
