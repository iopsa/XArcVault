package drive

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"

	"google.golang.org/api/googleapi"
)

// logErr renders err via errStatusForLog (round 38 low):
// the old %v rendering let upstream/filesystem error text
// -- which can embed account emails, Drive ids or
// credential paths -- reach the application log verbatim
// through every caller, undoing the logRef redaction at
// the call sites.
func logErr(msg string, err error) {
	log.Printf("%s %s", msg, errStatusForLog(err))
}

// logRefKey keys the logRef HMAC (round 38 low). The old
// unkeyed 32-bit SHA-256 prefix was dictionary-reversible
// for low-entropy values (account emails are guessable)
// and collided at birthday scale within a large tree's
// log lines. A per-process random key makes refs
// unguessable from the log alone; 64 bits of output makes
// accidental collisions negligible. Refs are stable
// within one process run (handlers.logRef delegates here,
// so both packages render the same ref for the same
// value) and deliberately NOT stable across restarts --
// the log is an operational record, not an index, and a
// persisted key would need secret storage for no
// operational gain. If crypto/rand ever failed the key
// stays zero: refs degrade to the old deterministic
// behaviour, never to raw values.
var logRefKey [32]byte

func init() {
	_, _ = rand.Read(logRefKey[:])
}

// LogRef renders an account email, filename or Drive id
// for the application log as a short keyed hash: raw
// emails/filenames/ids must not appear in the log, while
// a stable ref still correlates lines about the same
// value within a run.
func LogRef(raw string) string {
	if raw == "" {
		return "ref:-"
	}
	mac := hmac.New(sha256.New, logRefKey[:])
	_, _ = mac.Write([]byte(raw))
	return fmt.Sprintf("ref:%x", mac.Sum(nil)[:8])
}

func logRef(raw string) string { return LogRef(raw) }

// safeKeyForLog renders a file-derived key, email or filename
// for a log line as hash + length only (round 37 low,
// replacing the round-28 quoted rendering): the value itself
// -- which may be an account email or a filename -- never
// reaches the log, and control characters in it cannot forge
// log lines. The length helps tell a truncated/oversized
// hand-edited value from a plausible one.
func safeKeyForLog(raw string) string {
	return fmt.Sprintf("%s (%d chars total)", logRef(raw), len([]rune(raw)))
}

// errStatusForLog renders an error as status/reason/type
// only (round 37 low): upstream error text can embed
// account emails or Drive ids. Wrapped sentinel errors
// (ErrPoolLoadDegraded and friends) render as their type
// plus the sentinel name is lost -- callers that need the
// detail log counts/refs themselves; the partial strings
// inside a degraded-load error carry logRefs only.
// ErrStatusForLog is errStatusForLog for handlers.
func ErrStatusForLog(err error) string { return errStatusForLog(err) }

func errStatusForLog(err error) string {
	if err == nil {
		return "-"
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) && gerr.Code != 0 {
		for _, e := range gerr.Errors {
			if e.Reason != "" {
				return fmt.Sprintf("status %d %s", gerr.Code, e.Reason)
			}
		}
		return fmt.Sprintf("status %d", gerr.Code)
	}
	if errors.Is(err, ErrPoolLoadDegraded) {
		return "pool load degraded"
	}
	return fmt.Sprintf("%T", err)
}
