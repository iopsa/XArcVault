package logsafe

import (
	"strings"
	"testing"

	"google.golang.org/api/googleapi"
)

// Round 39 low: refs are keyed/stable/raw-free, SafeKey
// carries no length, ErrStatus whitelists alphabetic
// googleapi Reasons only.
func TestRound39Logsafe(t *testing.T) {
	ref := LogRef("user@example.com")
	if ref != LogRef("user@example.com") || strings.Contains(ref, "user@example.com") ||
		!strings.HasPrefix(ref, "ref:") || len(ref) != len("ref:")+16 {
		t.Fatalf("LogRef=%q malformed/unstable", ref)
	}
	if SafeKey("user@example.com") != ref {
		t.Fatal("SafeKey must be the bare ref (no length suffix)")
	}
	if got := ErrStatus(&googleapi.Error{Code: 429,
		Errors: []googleapi.ErrorItem{{Reason: "rateLimitExceeded"}}}); got != "status 429 rateLimitExceeded" {
		t.Fatalf("ErrStatus=%q", got)
	}
	if got := ErrStatus(&googleapi.Error{Code: 429,
		Errors: []googleapi.ErrorItem{{Reason: "x@y.example/path"}}}); got != "status 429" {
		t.Fatalf("ErrStatus non-alpha reason=%q, want status only", got)
	}
}
