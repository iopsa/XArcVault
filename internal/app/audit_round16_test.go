package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// jsFunctionSlice returns the source of the top-level function
// whose declaration starts with marker, up to the next top-level
// function declaration (or EOF), so assertions are scoped to that
// function instead of matching text elsewhere in app.js.
func jsFunctionSlice(t *testing.T, js, marker string) string {
	t.Helper()
	start := strings.Index(js, marker)
	if start == -1 {
		t.Fatalf("app.js has no %q", marker)
	}
	fn := js[start+len(marker):]
	end := len(fn)
	for _, next := range []string{"\nfunction ", "\nasync function "} {
		if i := strings.Index(fn, next); i != -1 && i < end {
			end = i
		}
	}
	return fn[:end]
}

func readAppJS(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "static", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Round 16 (Low): the security action buttons (revoke sessions,
// TOTP setup/enable/disable, backup export/import) stayed enabled
// while their async handler ran, so a double-click or a second
// action clicked during a confirm/step-up prompt fired overlapping
// requests. All six now run through runSecurityAction, which
// admits one action at a time, disables every security button for
// the whole run, and re-enables them in finally. No JS test
// harness, so pin the wiring like the round 7/8/9/15 tests.
func TestSecurityActionsInFlightGuardFrontendWiring(t *testing.T) {
	js := readAppJS(t)

	// Every security button is in the guard's disable list.
	idsStart := strings.Index(js, "const SECURITY_ACTION_BUTTON_IDS = [")
	if idsStart == -1 {
		t.Fatal("app.js has no SECURITY_ACTION_BUTTON_IDS")
	}
	ids := js[idsStart:]
	if end := strings.Index(ids, "];"); end != -1 {
		ids = ids[:end]
	}
	actions := []struct{ id, handler string }{
		{"revoke-sessions-btn", "handleRevokeSessions"},
		{"totp-setup-btn", "handleTOTPSetup"},
		{"totp-enable-btn", "handleTOTPEnable"},
		{"totp-disable-btn", "handleTOTPDisable"},
		{"backup-export-btn", "handleBackupExport"},
		{"backup-import-btn", "handleBackupImport"},
	}
	for _, a := range actions {
		if !strings.Contains(ids, `"`+a.id+`"`) {
			t.Errorf("SECURITY_ACTION_BUTTON_IDS missing %q", a.id)
		}
		// Bound through the guard, never directly to the handler.
		want := `document.getElementById("` + a.id + `")?.addEventListener("click", () => runSecurityAction(` + a.handler + `));`
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing guarded binding %q", want)
		}
		if strings.Contains(js, `addEventListener("click", `+a.handler+`)`) {
			t.Errorf("%s is still bound directly, bypassing the in-flight guard", a.handler)
		}
	}

	// The guard itself: refuse re-entry, disable before running,
	// re-enable in finally so cancels/errors/early returns cannot
	// leave the buttons stuck disabled.
	fn := jsFunctionSlice(t, js, "async function runSecurityAction(action) {")
	for _, want := range []string{
		"if (securityActionInFlight) return;",
		"securityActionInFlight = true;",
		"buttons.forEach((btn) => { btn.disabled = true; });",
		"await action();",
		"} finally {",
		"securityActionInFlight = false;",
		"buttons.forEach((btn) => { btn.disabled = false; });",
	} {
		if !strings.Contains(fn, want) {
			t.Errorf("runSecurityAction missing %q", want)
		}
	}
	// Order: claim the slot, disable, run, then re-enable in finally.
	claim := strings.Index(fn, "securityActionInFlight = true;")
	disable := strings.Index(fn, "btn.disabled = true")
	run := strings.Index(fn, "await action();")
	finally := strings.Index(fn, "} finally {")
	enable := strings.Index(fn, "btn.disabled = false")
	if claim == -1 || disable == -1 || run == -1 || finally == -1 || enable == -1 ||
		!(claim < disable && disable < run && run < finally && finally < enable) {
		t.Error("runSecurityAction order is not claim -> disable -> run -> finally -> re-enable")
	}
}

// Round 16 (Low): the modal Tab trap selected only buttons, inputs
// and [tabindex] elements that were not disabled. Links, selects
// and textareas were outside the trap (Tab wrapped past the
// wizard's Google Cloud Console link), while controls inside
// hidden areas were included, so first/last could be invisible and
// wrapping sent focus nowhere visible. The trap now cycles over
// visibleFocusableElements: tabbable (links included, disabled and
// inert excluded) and rendered (hidden subtrees excluded) only,
// and focus outside the cycle (the tabindex=-1 modal container)
// enters at the matching end instead of escaping.
func TestModalFocusTrapVisibleFocusableFrontendWiring(t *testing.T) {
	js := readAppJS(t)

	fn := jsFunctionSlice(t, js, "function visibleFocusableElements(container) {")
	for _, want := range []string{
		// Links and every other natively tabbable kind. (Round 17
		// removed iframe/audio/video from this list: their stops
		// live in the frame/shadow DOM and are sentinel-guarded in
		// the preview modal instead — see audit_round17_test.go.)
		"'a[href], button, input, select, textarea, summary, '",
		`'[contenteditable]:not([contenteditable="false"]), [tabindex]'`,
		`el.matches("iframe, audio, video, [data-focus-sentinel]")`,
		// Tabbable only: no negative tabindex, no disabled (the
		// :disabled pseudo-class also covers a disabled fieldset),
		// nothing inert.
		"el.tabIndex < 0",
		`el.matches(":disabled")`,
		`el.closest("[inert]")`,
		// Rendered only: empty client rects for a display:none
		// subtree (.hidden, [hidden], input type=hidden), computed
		// visibility for visibility:hidden, which still lays out.
		"el.getClientRects().length === 0",
		"window.getComputedStyle(el)",
		`style.display !== "none"`,
		`style.visibility !== "hidden"`,
		`style.visibility !== "collapse"`,
	} {
		if !strings.Contains(fn, want) {
			t.Errorf("visibleFocusableElements missing %q", want)
		}
	}

	// The trap uses that list, keeps Tab inside when nothing is
	// tabbable, and pulls focus into the cycle when it sits on the
	// modal container or a just-hidden/disabled control.
	chrome := jsFunctionSlice(t, js, "function bindGlassModalChrome() {")
	for _, want := range []string{
		"const focusable = visibleFocusableElements(modal);",
		"if (!focusable.length) {",
		"const idx = focusable.indexOf(document.activeElement);",
		"if (idx === -1) {",
		"(e.shiftKey ? last : first).focus();",
		"} else if (e.shiftKey && idx === 0) {",
		"} else if (!e.shiftKey && idx === focusable.length - 1) {",
	} {
		if !strings.Contains(chrome, want) {
			t.Errorf("bindGlassModalChrome missing %q", want)
		}
	}
	// The old selector, which missed links and included hidden
	// controls, must be gone.
	if strings.Contains(js, `'button:not(:disabled), input:not(:disabled), [tabindex]:not([tabindex="-1"])'`) {
		t.Error("app.js still uses the old focus-trap selector")
	}
}
