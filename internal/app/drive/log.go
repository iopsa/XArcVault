package drive

import (
	"fmt"
	"log"
)

func logErr(msg string, args ...interface{}) {
	log.Printf("%s %v", msg, args)
}

// safeKeyForLog renders a file-derived key, email or filename
// (a hand-edited token-store key, a service account's
// client_email, a credentials-dir filename) for a log line:
// %q escapes control characters/U+FEFF (no log forging via
// embedded newlines) and the value is capped so a huge key or
// address — a token-store key or client_email can be tens of
// KiB in a hand-edited/restored file — cannot bloat the log,
// while still naming the value to fix. Every log site that
// interpolates such a value goes through here; pooled account
// emails need no help (ValidAccountEmail bounds them to 320
// chars with no whitespace).
func safeKeyForLog(raw string) string {
	const maxRunes = 128
	runes := []rune(raw)
	if len(runes) > maxRunes {
		return fmt.Sprintf("%q… (%d chars total)", string(runes[:maxRunes]), len(runes))
	}
	return fmt.Sprintf("%q", raw)
}
