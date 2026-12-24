package drive

import (
	"errors"
	"log"

	"drivestash/internal/app/logsafe"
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

// LogRef renders an account email, filename or Drive id
// for the application log as a short keyed hash: raw
// emails/filenames/ids must not appear in the log, while
// a stable ref still correlates lines about the same
// value within a run. Round 39 low: the implementation
// moved to internal/app/logsafe so config/handlers/server
// render the identical ref (and a crypto/rand failure at
// init fails closed there instead of degrading to a
// deterministic zero key).
func LogRef(raw string) string { return logsafe.LogRef(raw) }

func logRef(raw string) string { return LogRef(raw) }

// safeKeyForLog renders a file-derived key, email or
// filename for a log line as a keyed ref only (round 37
// low; round 39 low drops the exact-length suffix, which
// was itself identifying detail).
func safeKeyForLog(raw string) string {
	return logsafe.SafeKey(raw)
}

// errStatusForLog renders an error as status/reason/type
// only (round 37 low, Reason whitelist round 39):
// upstream error text can embed account emails or Drive
// ids. Wrapped sentinel errors (ErrPoolLoadDegraded and
// friends) render as their sentinel name; callers that
// need the detail log counts/refs themselves; the
// partial strings inside a degraded-load error carry
// logRefs only.
// ErrStatusForLog is errStatusForLog for handlers/server.
func ErrStatusForLog(err error) string { return errStatusForLog(err) }

func errStatusForLog(err error) string {
	if err == nil {
		return "-"
	}
	if errors.Is(err, ErrPoolLoadDegraded) {
		return "pool load degraded"
	}
	return logsafe.ErrStatus(err)
}
