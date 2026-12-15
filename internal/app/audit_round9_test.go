package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cssBlock returns the declaration block for the first rule whose
// selector line is exactly selector ("" when absent), so assertions
// are scoped to that rule instead of matching declarations that
// happen to exist elsewhere in the stylesheet.
func cssBlock(css, selector string) string {
	i := strings.Index(css, "\n"+selector+" {")
	if i == -1 {
		return ""
	}
	rest := css[i+len(selector)+3:]
	j := strings.Index(rest, "\n}")
	if j == -1 {
		return ""
	}
	return rest[:j]
}

// Round 9 #2: backup-import warnings were joined into one toast
// string with a fixed 15s dismissal and no height cap or wrapping
// rule, so many/long warnings overflowed the viewport unreadably
// and then vanished mid-read. They now render as a list in a
// viewport-capped, internally scrolling, wrapping toast body, and
// long warnings (more than one, or over 240 characters) persist
// until dismissed. No JS test harness, so pin the wiring like the
// round 7/8 frontend tests.
func TestImportWarningsToastFrontendWiring(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "static", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	js, css := read("app.js"), read("style.css")

	for _, want := range []string{
		// List rendering, each warning inert via textContent.
		"options.items",
		`list.className = "glass-toast-list"`,
		"li.textContent = item",
		"body.append(title, list)",
		// Persist-until-dismiss for long warnings; a single short
		// warning keeps the 15s auto-dismiss.
		"const longWarnings = importWarnings.length > 1 || warningChars > 240;",
		`"info", longWarnings ? 0 : 15000,`,
		"{ items: importWarnings, persist: longWarnings }",
		"const persist = options.persist === true || !(duration > 0);",
		// Timed toasts pause while hovered/focused (reading or
		// scrolling the list cannot race the dismissal).
		`el.addEventListener("mouseenter"`,
		`el.addEventListener("focusin"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
	// The old single-blob rendering must be gone.
	if strings.Contains(js, "importWarnings.join(") {
		t.Error("app.js still joins import warnings into one toast string")
	}

	// Toast stack and single toast are viewport-capped; the body
	// scrolls and wraps long unbroken strings.
	for selector, wants := range map[string][]string{
		"#toast-container":  {"max-height: calc(100dvh - 2rem)", "overflow-y: auto"},
		".glass-toast":      {"max-height: calc(100dvh - 2rem)"},
		".glass-toast-body": {"max-height:", "overflow-y: auto", "overflow-wrap: anywhere"},
		".glass-toast-list": {"display: grid"},
	} {
		block := cssBlock(css, selector)
		if block == "" {
			t.Errorf("style.css missing rule %s", selector)
			continue
		}
		for _, want := range wants {
			if !strings.Contains(block, want) {
				t.Errorf("style.css %s block missing %q:\n%s", selector, want, block)
			}
		}
	}
}
