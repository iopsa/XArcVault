package drive

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log"

	"google.golang.org/api/googleapi"
)

func logErr(msg string, args ...interface{}) {
	log.Printf("%s %v", msg, args)
}

// logRef renders an account email, filename or Drive id for
// the application log as a short hash (round 37 low): raw
// emails/filenames/ids must not appear in the log, while a
// stable ref still correlates lines about the same value.
func logRef(raw string) string {
	if raw == "" {
		return "ref:-"
	}
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("ref:%x", sum[:4])
}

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
// account emails or Drive ids.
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
	return fmt.Sprintf("%T", err)
}
