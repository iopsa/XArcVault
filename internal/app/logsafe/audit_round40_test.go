package logsafe

import (
	"strings"
	"testing"

	"google.golang.org/api/googleapi"
)

// Round 40 low: reason length cap + SafeText scrubbing
// for the startup %v surface.
func TestRound40Logsafe(t *testing.T) {
	long := strings.Repeat("a", 65)
	if got := ErrStatus(&googleapi.Error{Code: 403,
		Errors: []googleapi.ErrorItem{{Reason: long}}}); got != "status 403" {
		t.Fatalf("ErrStatus long reason=%q, want status only", got)
	}
	if got := ErrStatus(&googleapi.Error{Code: 403,
		Errors: []googleapi.ErrorItem{{Reason: strings.Repeat("a", 64)}}}); !strings.HasPrefix(got, "status 403 a") {
		t.Fatalf("ErrStatus 64-char reason=%q, want rendered", got)
	}

	raw := "reading backup import journal /srv/app/oauth_config.json.import-journal: " +
		"open /srv/app/oauth_config.json.import-journal: permission denied " +
		"for user@example.com via https://panel.example.com/api — inspect it and restart"
	got := SafeText(raw)
	for _, leak := range []string{"/srv/app", "user@example.com", "panel.example.com"} {
		if strings.Contains(got, leak) {
			t.Fatalf("SafeText leaks %q: %q", leak, got)
		}
	}
	if !strings.Contains(got, "inspect it and restart") ||
		!strings.Contains(got, "ref:") {
		t.Fatalf("SafeText dropped guidance or refs: %q", got)
	}
	// Prose separators and fixed filenames survive.
	prose := SafeText("restore oauth_config.json / oauth_tokens.json from .bak copies")
	if prose != "restore oauth_config.json / oauth_tokens.json from .bak copies" {
		t.Fatalf("SafeText mangled prose: %q", prose)
	}
	// Length cap.
	if got := SafeText(strings.Repeat("x", 2000)); len([]rune(got)) > 513 {
		t.Fatalf("SafeText uncapped: %d runes", len([]rune(got)))
	}
}
