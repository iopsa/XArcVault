// Package handlers implements the HTTP endpoints mirroring the original Node version:
// login (725-747), OAuth (750-865), storage (871-914), files (917-1042),
// download (1091-1248) and upload (1250-1436).
package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/middleware"
)

var (
	driveIDRe     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)       // the original Node version isValidDriveId
	rangeRe       = regexp.MustCompile(`^bytes=(\d*)-(\d*)$`)    // the original Node version parseRange
	encodeNonSafe = regexp.MustCompile(`[^A-Za-z0-9\-_.!~*'()]`) // encodeURIComponent equivalent
)

const rootPlaceholder = "YOUR_SHARED_ROOT_FOLDER_ID_HERE"

// isValidDriveID implements isValidDriveId (length<=256, URL-safe).
func isValidDriveID(id string) bool {
	return id != "" && len(id) <= 256 && driveIDRe.MatchString(id)
}

// escapeDriveQueryValue implements escapeDriveQueryValue.
func escapeDriveQueryValue(v string) string {
	s := strings.ReplaceAll(v, `\`, `\\`)
	return strings.ReplaceAll(s, `'`, `\'`)
}

// escapeHTML implements escapeHtml (OAuth callback pages).
func escapeHTML(v string) string {
	return strings.NewReplacer(
		`&`, `&amp;`,
		`<`, `&lt;`,
		`>`, `&gt;`,
		`"`, `&quot;`,
		`'`, `&#39;`,
	).Replace(v)
}

// encodeURIComponent mirrors the JS builtin used by contentDisposition.
func encodeURIComponent(s string) string {
	return encodeNonSafe.ReplaceAllStringFunc(s, func(c string) string {
		out := make([]byte, 0, len(c)*3)
		for i := 0; i < len(c); i++ {
			b := c[i]
			out = append(out, '%', upperHex(b>>4), upperHex(b&0xF))
		}
		return string(out)
	})
}

func upperHex(b byte) byte {
	if b < 10 {
		return '0' + b
	}
	return 'A' + b - 10
}

// formatBytes implements formatBytesServer (binary units, 1 decimal).
func formatBytes(n int64) string {
	if n <= 0 {
		return "unlimited"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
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

// byteRange mirrors parseRange(); prev=true when a header was provided.
type byteRange struct {
	start, end int64
}

func parseRange(header string, total int64) (rng byteRange, present, invalid bool) {
	if header == "" {
		return
	}
	if total <= 0 {
		// Any range of a 0-byte file is unsatisfiable (416), including the
		// suffix form, which would otherwise yield end=-1.
		invalid = true
		return
	}
	m := rangeRe.FindStringSubmatch(strings.TrimSpace(header))
	if m == nil {
		invalid = true
		return
	}
	rawStart, rawEnd := m[1], m[2]
	if rawStart == "" && rawEnd == "" {
		invalid = true
		return
	}
	if rawStart == "" {
		// Suffix range: last N bytes ("bytes=-500").
		suffixLen, err := strconv.ParseInt(rawEnd, 10, 64)
		if err != nil || suffixLen <= 0 {
			invalid = true
			return
		}
		start := total - suffixLen
		if start < 0 {
			start = 0
		}
		rng = byteRange{start: start, end: total - 1}
	} else {
		start, err := strconv.ParseInt(rawStart, 10, 64)
		if err != nil || start >= total {
			invalid = true
			return
		}
		end := total - 1
		if rawEnd != "" {
			e, err := strconv.ParseInt(rawEnd, 10, 64)
			if err != nil {
				invalid = true
				return
			}
			end = e
		}
		if end > total-1 {
			end = total - 1
		}
		if end < start {
			invalid = true
			return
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

// writeJSON mirrors res.json (Content-Type set by Express).
func writeJSON(w http.ResponseWriter, status int, payload interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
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
	var sb strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// truncateRunes caps s at n runes (audit details, usernames).
func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
