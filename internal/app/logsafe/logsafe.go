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
	// relPathLike matches a relative path (round 41
	// low, widened round 42 low): an explicit ./ ../
	// prefix with any tail, two or more directory
	// segments with any tail, or one directory segment
	// ending in a file-like segment. The old
	// extension-only rule leaked extensionless paths
	// ("credentials/oauth", "data/backup/tokens",
	// "./secrets"). A single slash between plain words
	// ("login/logout", "and/or") is still prose and
	// survives; sensitiveRelPathLike below covers the
	// one-slash shapes whose segments name credential
	// material.
	relPathLike = regexp.MustCompile(
		`\.{1,2}/[^\s]*` +
			`|(?:[\p{L}\p{N}._~+\-]+/){2,}[\p{L}\p{N}._~+\-]*` +
			`|(?:[\p{L}\p{N}._~+\-]+/)+[\p{L}\p{N}._~+\-]*\.[A-Za-z0-9]{1,10}`)
	// sensitiveRelPathLike matches a one-slash relative
	// path with a credential-flavoured segment or an
	// underscore/digit segment ("credentials/oauth",
	// "private/keys", "data/oauth_tokens"), which the
	// plain-prose exemption above would leak (round 42
	// low).
	sensitiveRelPathLike = regexp.MustCompile(
		`(?i)(?:[\p{L}\p{N}._~+\-]*` +
			`(?:credential|secret|private|token|password|passwd|auth|oauth|session|cookie|vault|backup|config|key)` +
			`[\p{L}\p{N}._~+\-]*/[\p{L}\p{N}._~+\-]+` +
			`|[\p{L}\p{N}._~+\-]+/[\p{L}\p{N}._~+\-]*` +
			`(?:credential|secret|private|token|password|passwd|auth|oauth|session|cookie|vault|backup|config|key)` +
			`[\p{L}\p{N}._~+\-]*` +
			`|[\p{L}\p{N}._~+\-]*[_\p{N}][\p{L}\p{N}._~+\-]*/[\p{L}\p{N}._~+\-]+` +
			`|[\p{L}\p{N}._~+\-]+/[\p{L}\p{N}._~+\-]*[_\p{N}][\p{L}\p{N}._~+\-]*)`)
	// relSpacePathLike matches a relative path whose
	// segments contain spaces, ending in a file-like
	// segment (round 42 low, the relative twin of
	// absSpacePathLike): "my folder/config.json".
	relSpacePathLike = regexp.MustCompile(
		`(?:[^/\s]+/)*[^/\s]+ [^/\s]+/[^/\s]*\.[A-Za-z0-9]{1,10}`)
	// winPathLike matches a Windows drive path or UNC
	// share (round 41 low), segments possibly spaced
	// when a backslash follows.
	winPathLike = regexp.MustCompile(
		`[A-Za-z]:\\(?:[^\\\s]+(?: [^\\\s]+)*\\)*[^\\\s]*` +
			`|\\\\[^\\\s]+(?:\\[^\\\s]+)+`)
	// urlLike matches a URL with an authority, whose host
	// may be the private panel domain.
	urlLike = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/]+(?:/[^\s]*)?`)
	// ipv4Like matches an IPv4 literal with optional
	// port (round 42 low: "listen tcp 103.172.1.70:3098"
	// leaked through the bare-host rule, whose numeric
	// last label read as prose). scrubIPv4 validates
	// the octets so a four-part version survives when
	// it cannot be an address.
	ipv4Like = regexp.MustCompile(
		`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]+)?\b`)
	// ipv6Like matches a bracketed or bare IPv6 literal
	// with at least two colons (round 42 low). A plain
	// clock time ("12:34:56") has decimal-only groups
	// and no hex letter or "::"; scrubIPv6 keeps those.
	ipv6Like = regexp.MustCompile(
		`\[[0-9A-Fa-f:]+\](?::[0-9]+)?` +
			`|\b[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,}(?::[0-9]+)?\b`)
	// secretKVLike matches a secret-bearing key=value
	// (or key: value) pair (round 42 low:
	// "refresh_token=1//0g..." and "client_secret: ..."
	// leaked verbatim; no earlier pattern covered a
	// bare token assignment). The key stays readable,
	// the value becomes a ref.
	secretKVLike = regexp.MustCompile(
		`(?i)\b([A-Za-z0-9_-]*(?:token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth|session|cookie|bearer)[A-Za-z0-9_-]*)(\s*[:=]\s*)("[^"]*"|'[^']*'|(?:bearer\s+)?[^\s,;]+)`)
	// bearerLike matches an Authorization bearer token
	// with no key=value shape (round 42 low).
	bearerLike = regexp.MustCompile(
		`(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
	// jwtLike matches a JWT-shaped token (round 42 low).
	jwtLike = regexp.MustCompile(
		`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b`)
	// bareHostLike matches a dotted host/filename
	// candidate with no scheme (round 41 low: the panel
	// domain named bare in guidance leaked; round 42
	// low: underscores join the labels so
	// "my_secret_file.txt" matches whole instead of
	// leaking its prefix). scrubBareHost decides host
	// vs filename vs prose.
	bareHostLike = regexp.MustCompile(
		`[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?)+(?::[0-9]+)?(?:/[^\s]*)?`)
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
	"pdf": true, "xlsx": true, "xls": true, "docx": true,
	"doc": true, "pptx": true, "csv": true, "7z": true,
	"rar": true, "xz": true, "bz2": true, "zst": true,
	"mp4": true, "mkv": true, "mov": true, "mp3": true,
	"wav": true, "flac": true, "db": true, "sqlite": true,
	"sqlite3": true, "env": true, "yaml": true, "yml": true,
	"toml": true, "ini": true, "conf": true, "cfg": true,
	"exe": true, "dll": true, "so": true, "dylib": true,
	"bin": true, "dat": true, "tmp": true, "part": true,
	"epub": true, "iso": true, "img": true, "apk": true,
}

// fixedFilenames are the app's own fixed filenames that
// operator guidance names bare; they identify nothing
// and survive SafeText (round 42 low). Any OTHER
// filename with an extension is user data
// ("laporan-keuangan.xlsx", "my_secret_file.txt") and
// becomes a ref -- the old rule kept every
// known-extension filename verbatim.
var fixedFilenames = map[string]bool{
	"oauth_config.json": true,
	"oauth_tokens.json": true,
	"readme.md":         true,
	"changelog.md":      true,
	"license.md":        true,
	"dockerfile":        true,
}

func scrubBareHost(candidate string) string {
	host := candidate
	if i := strings.IndexAny(host, ":/"); i >= 0 {
		host = host[:i]
	}
	last := host[strings.LastIndex(host, ".")+1:]
	if len(last) < 2 {
		return candidate
	}
	if fileExtLabels[strings.ToLower(last)] {
		// Filename: only the fixed app filenames (and
		// only bare, with no port/path tail) survive.
		if host == candidate && fixedFilenames[strings.ToLower(host)] {
			return candidate
		}
		return LogRef(candidate)
	}
	for i := 0; i < len(last); i++ {
		c := last[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return candidate
		}
	}
	return LogRef(candidate)
}

// scrubIPv4 refs a dotted quad only when every octet
// is a real address octet (round 42 low).
func scrubIPv4(candidate string) string {
	host := candidate
	if i := strings.Index(host, ":"); i >= 0 {
		host = host[:i]
	}
	for _, octet := range strings.Split(host, ".") {
		n := 0
		for i := 0; i < len(octet); i++ {
			n = n*10 + int(octet[i]-'0')
		}
		if n > 255 {
			return candidate
		}
	}
	return LogRef(candidate)
}

// scrubIPv6 refs a colon-hex candidate only when it
// cannot be a clock time: bracketed, containing "::",
// or carrying a hex letter (round 42 low).
func scrubIPv6(candidate string) string {
	if strings.HasPrefix(candidate, "[") ||
		strings.Contains(candidate, "::") {
		return LogRef(candidate)
	}
	for i := 0; i < len(candidate); i++ {
		c := candidate[i]
		if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			return LogRef(candidate)
		}
	}
	return candidate
}

// scrubSecretKV keeps the key, refs the value (round
// 42 low).
func scrubSecretKV(match string) string {
	parts := secretKVLike.FindStringSubmatch(match)
	if parts == nil {
		return LogRef(match)
	}
	return parts[1] + parts[2] + LogRef(parts[3])
}

// scrubBearer keeps the scheme word, refs the token
// (round 42 low).
func scrubBearer(match string) string {
	parts := bearerLike.FindStringSubmatch(match)
	if parts == nil {
		return LogRef(match)
	}
	return parts[1] + LogRef(parts[2])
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
	// Secret assignments first: their values may
	// themselves look like URLs, paths or hosts, and
	// the whole value must go (round 42 low).
	s = secretKVLike.ReplaceAllStringFunc(s, scrubSecretKV)
	s = bearerLike.ReplaceAllStringFunc(s, scrubBearer)
	s = jwtLike.ReplaceAllStringFunc(s, LogRef)
	s = urlLike.ReplaceAllStringFunc(s, LogRef)
	s = emailLike.ReplaceAllStringFunc(s, LogRef)
	s = ipv4Like.ReplaceAllStringFunc(s, scrubIPv4)
	s = ipv6Like.ReplaceAllStringFunc(s, scrubIPv6)
	s = winPathLike.ReplaceAllStringFunc(s, LogRef)
	s = absSpacePathLike.ReplaceAllStringFunc(s, LogRef)
	s = absPathLike.ReplaceAllStringFunc(s, LogRef)
	s = relSpacePathLike.ReplaceAllStringFunc(s, LogRef)
	s = relPathLike.ReplaceAllStringFunc(s, LogRef)
	s = sensitiveRelPathLike.ReplaceAllStringFunc(s, LogRef)
	s = bareHostLike.ReplaceAllStringFunc(s, scrubBareHost)
	if runes := []rune(s); len(runes) > 512 {
		s = string(runes[:512]) + "…"
	}
	return strings.TrimSpace(s)
}
