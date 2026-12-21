// Package logsafe renders identifiers and errors for the
// application log without leaking raw values (round 39
// low, completing the round 37/38 redaction): account
// emails, Drive ids, filenames and filesystem paths must
// not reach the log, while a stable keyed ref still
// correlates lines about the same value within one run.
// It lives below config/drive/handlers so every package
// renders the SAME ref for the same value without an
// import cycle (drive imports config, so config cannot
// use drive.LogRef).
package logsafe

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"google.golang.org/api/googleapi"
)

// refKey keys the LogRef HMAC. A per-process random key
// makes refs unguessable from the log alone (the old
// unkeyed hash was dictionary-reversible for guessable
// account emails); 64 bits of output makes accidental
// collisions negligible. Refs are stable within one
// process run and deliberately NOT across restarts.
//
// Round 39 low: a crypto/rand failure at init panics
// instead of silently degrading to a zero (deterministic,
// dictionary-reversible) key -- fail closed at startup,
// when the operator can see it, rather than emitting
// reversible refs for the life of the process.
var refKey [32]byte

func init() {
	if _, err := rand.Read(refKey[:]); err != nil {
		panic("logsafe: crypto/rand failed, refusing to emit reversible log refs: " + err.Error())
	}
}

// LogRef renders an account email, filename, Drive id or
// path for the application log as a short keyed hash.
func LogRef(raw string) string {
	if raw == "" {
		return "ref:-"
	}
	mac := hmac.New(sha256.New, refKey[:])
	_, _ = mac.Write([]byte(raw))
	return fmt.Sprintf("ref:%x", mac.Sum(nil)[:8])
}

// SafeKey renders a file-derived key/email/filename for a
// log line. Round 39 low: it no longer appends the exact
// length -- the length of a hand-edited key/email is
// itself identifying detail the log does not need.
func SafeKey(raw string) string { return LogRef(raw) }

// ErrStatus renders an error as status/reason/type only:
// upstream and filesystem error text can embed account
// emails, Drive ids, credential paths or secret-bearing
// filenames. Round 39 low: a googleapi Reason is only
// rendered when it is purely alphabetic ([A-Za-z]+, the
// shape of every real Drive reason); anything else -- a
// reason field carrying an email/id/path through a buggy
// or hostile upstream -- is dropped, never logged raw.
func ErrStatus(err error) string {
	if err == nil {
		return "-"
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) && gerr.Code != 0 {
		for _, e := range gerr.Errors {
			if isAlphaReason(e.Reason) {
				return fmt.Sprintf("status %d %s", gerr.Code, e.Reason)
			}
		}
		return fmt.Sprintf("status %d", gerr.Code)
	}
	return fmt.Sprintf("%T", err)
}

func isAlphaReason(s string) bool {
	// Round 40 low: cap the length too -- every real
	// Drive reason is a short camelCase token, and an
	// unbounded alphabetic reason from a buggy/hostile
	// upstream could smuggle a long identifying string
	// (or just flood the log) past the alpha whitelist.
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) {
			return false
		}
	}
	return true
}

var (
	// emailLike matches an email-shaped substring.
	emailLike = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	// absPathLike matches an absolute unix path with at
	// least two segments (a lone "/word" in prose or a
	// "a / b" separator is not a path leak). Segments
	// may carry unicode letters (round 41 low: a path
	// under a non-ASCII directory previously leaked
	// everything past the first non-ASCII byte).
	absPathLike = regexp.MustCompile(`/(?:[\p{L}\p{N}._~+\-]+/)+[\p{L}\p{N}._~+\-]*`)
	// absSpacePathLike matches an absolute path whose
	// segments contain spaces, ending in a file-like
	// segment (round 41 low): "/srv/my folder/config
	// .json" style leaks. The file-extension ending
	// keeps ordinary prose with slashes intact.
	absSpacePathLike = regexp.MustCompile(
		`/(?:[^/\s]+(?: [^/\s]+)*/)+[^/\s]*\.[A-Za-z0-9]{1,10}`)
	// relPathLike matches a relative path with at least
	// one directory segment ending in a file-like
	// segment, or an explicit ./ ../ prefix (round 41
	// low: "credentials/oauth_tokens.json" leaked
	// verbatim). The extension requirement keeps prose
	// like "login/logout" or "and/or" readable, and a
	// bare fixed filename ("oauth_config.json") is not
	// a path and survives.
	relPathLike = regexp.MustCompile(
		`(?:\.{1,2}/)?(?:[\p{L}\p{N}._~+\-]+/)+[\p{L}\p{N}._~+\-]*\.[A-Za-z0-9]{1,10}`)
	// winPathLike matches a Windows drive path or UNC
	// share (round 41 low), segments possibly spaced
	// when a backslash follows.
	winPathLike = regexp.MustCompile(
		`[A-Za-z]:\\(?:[^\\\s]+(?: [^\\\s]+)*\\)*[^\\\s]*` +
			`|\\\\[^\\\s]+(?:\\[^\\\s]+)+`)
	// urlLike matches a URL with an authority, whose host
	// may be the private panel domain.
	urlLike = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/]+(?:/[^\s]*)?`)
	// bareHostLike matches a dotted host candidate with
	// no scheme (round 41 low: the panel domain named
	// bare in guidance leaked). scrubBareHost decides:
	// a candidate whose last label is a known file
	// extension, or not alphabetic, is prose/filename,
	// not a host.
	bareHostLike = regexp.MustCompile(
		`[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+(?::[0-9]+)?(?:/[^\s]*)?`)
)

// fileExtLabels are last labels that make a dotted
// candidate a filename, not a bare host.
var fileExtLabels = map[string]bool{
	"json": true, "js": true, "css": true, "html": true,
	"htm": true, "md": true, "txt": true, "log": true,
	"bak": true, "svg": true, "jpg": true, "jpeg": true,
	"png": true, "gif": true, "webp": true, "tar": true,
	"gz": true, "zip": true, "key": true, "pem": true,
	"crt": true, "p12": true, "go": true, "sh": true,
	"service": true, "woff2": true, "ico": true,
}

func scrubBareHost(candidate string) string {
	host := candidate
	if i := strings.IndexAny(host, ":/"); i >= 0 {
		host = host[:i]
	}
	last := host[strings.LastIndex(host, ".")+1:]
	if len(last) < 2 || fileExtLabels[strings.ToLower(last)] {
		return candidate
	}
	for i := 0; i < len(last); i++ {
		c := last[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return candidate
		}
	}
	return LogRef(candidate)
}

// SafeText renders free-form error/message text for the
// log (round 40 low, the startup %v surface): config and
// journal errors embed filesystem paths, account emails
// and URLs in their operator guidance, and printing them
// raw at startup leaked all three into the journal. The
// guidance survives; each email/path/URL substring is
// replaced by its keyed LogRef so lines still correlate,
// and the result is length-capped. It is a scrubber for
// text that must stay readable, not a substitute for
// ErrStatus where status/type alone suffices.
func SafeText(s string) string {
	s = urlLike.ReplaceAllStringFunc(s, LogRef)
	s = emailLike.ReplaceAllStringFunc(s, LogRef)
	s = winPathLike.ReplaceAllStringFunc(s, LogRef)
	s = absSpacePathLike.ReplaceAllStringFunc(s, LogRef)
	s = absPathLike.ReplaceAllStringFunc(s, LogRef)
	s = relPathLike.ReplaceAllStringFunc(s, LogRef)
	s = bareHostLike.ReplaceAllStringFunc(s, scrubBareHost)
	if runes := []rune(s); len(runes) > 512 {
		s = string(runes[:512]) + "…"
	}
	return strings.TrimSpace(s)
}
