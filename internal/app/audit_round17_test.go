package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readStatic17(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "static", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func wantAll17(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s missing %q", where, want)
		}
	}
}

// Round 17 (frontend): Enter in a TOTP enable/disable field
// implicitly submitted the enclosing #settings-form (Save settings)
// instead of running the TOTP action, and a settings save could
// overlap a running security action. Enter now routes to the
// field's action through runSecurityAction, and save/security
// refuse to start while the other runs. No JS test harness, so pin
// the wiring like the round 15/16 tests.
func TestTOTPEnterAndSettingsOverlapFrontendWiring(t *testing.T) {
	js := readAppJS(t)

	bind := jsFunctionSlice(t, js, "function bindUiHandlers() {")
	wantAll17(t, "bindUiHandlers", bind,
		`document.getElementById(fieldId)?.addEventListener("keydown", (e) => {`,
		`if (e.key !== "Enter" || e.isComposing) return;`,
		"e.preventDefault();",
		"runSecurityAction(action);",
		`bindEnterToSecurityAction("totp-enable-code", handleTOTPEnable);`,
		`bindEnterToSecurityAction("totp-disable-password", handleTOTPDisable);`,
		`bindEnterToSecurityAction("totp-disable-code", handleTOTPDisable);`,
	)

	save := jsFunctionSlice(t, js, "async function handleSaveSettings(event) {")
	wantAll17(t, "handleSaveSettings", save,
		"if (securityActionInFlight) {",
		"if (settingsSaveInFlight) {", // round 18: second save toasts instead of silent return
		"settingsSaveInFlight = true;",
		"settingsSaveInFlight = false;",
	)
	// The security guard runs before the save is claimed/sent.
	guard := strings.Index(save, "if (securityActionInFlight)")
	claim := strings.Index(save, "settingsSaveInFlight = true;")
	send := strings.Index(save, "fetchWithStepUp")
	if guard == -1 || claim == -1 || send == -1 || !(guard < claim && claim < send) {
		t.Error("handleSaveSettings order is not security-guard -> claim -> send")
	}

	run := jsFunctionSlice(t, js, "async function runSecurityAction(action) {")
	wantAll17(t, "runSecurityAction", run,
		"if (settingsSaveInFlight) {",
		".concat(SECURITY_ACTION_BLOCKED_BUTTON_IDS)",
	)
	// Save/Cancel/Logout/wizard are disabled for the whole run.
	blockedStart := strings.Index(js, "const SECURITY_ACTION_BLOCKED_BUTTON_IDS = [")
	if blockedStart == -1 {
		t.Fatal("app.js has no SECURITY_ACTION_BLOCKED_BUTTON_IDS")
	}
	blocked := js[blockedStart:]
	if end := strings.Index(blocked, "];"); end != -1 {
		blocked = blocked[:end]
	}
	for _, id := range []string{"settings-submit-btn", "settings-cancel-btn", "auth-btn", "launch-wizard-btn"} {
		if !strings.Contains(blocked, `"`+id+`"`) {
			t.Errorf("SECURITY_ACTION_BLOCKED_BUTTON_IDS missing %q", id)
		}
	}
}

// Round 17 (frontend): a security action that completed after
// sign-out (expiry/revocation elsewhere, or closing Settings and
// logging out underneath it) still repopulated the TOTP secret,
// downloaded the backup, rendered TOTP state and toasted. Logout
// and user-initiated Settings close are now refused/disabled
// during a run, and every handler re-checks its captured authEpoch
// after each await before any DOM/download/toast side effect.
func TestSecurityActionEpochGuardFrontendWiring(t *testing.T) {
	js := readAppJS(t)

	wantAll17(t, "authEpochCurrent", js,
		"function authEpochCurrent(epoch) {",
		"return epoch === authEpoch && isAuthenticated;",
	)

	closeSettings := jsFunctionSlice(t, js, "function closeSettingsModal(force = false) {")
	wantAll17(t, "closeSettingsModal", closeSettings,
		"if ((securityActionInFlight || settingsSaveInFlight) && !force) return false;", // round 18: save in flight also refuses
		"return true;",
	)
	// Teardown forces the close; Cancel must not pass its click
	// event as `force`, and the wizard opens only if Settings closed.
	wantAll17(t, "app.js", js,
		"closeModalById(modalStack[modalStack.length - 1].id, true)",
		`addEventListener("click", () => closeSettingsModal())`,
		"if (closeSettingsModal()) openWizard();",
	)
	if strings.Contains(js, `addEventListener("click", closeSettingsModal)`) {
		t.Error("settings Cancel still bound bare: the click event would bypass the close guard as force")
	}

	logout := jsFunctionSlice(t, js, "async function handleLogout() {")
	wantAll17(t, "handleLogout", logout, "if (securityActionInFlight || settingsSaveInFlight) return;") // round 18

	handlers := []struct{ marker, name string }{
		{"async function handleRevokeSessions() {", "handleRevokeSessions"},
		{"async function handleTOTPSetup() {", "handleTOTPSetup"},
		{"async function handleTOTPEnable() {", "handleTOTPEnable"},
		{"async function handleTOTPDisable() {", "handleTOTPDisable"},
		{"async function handleBackupExport() {", "handleBackupExport"},
		{"async function handleBackupImport() {", "handleBackupImport"},
	}
	for _, h := range handlers {
		fn := jsFunctionSlice(t, js, h.marker)
		wantAll17(t, h.name, fn,
			"const epoch = authEpoch;",
			"if (!authEpochCurrent(epoch)) return;",
			// Error toasts are epoch-gated too.
			"if (authEpochCurrent(epoch)) {",
		)
		// The epoch is captured before the first await.
		capture := strings.Index(fn, "const epoch = authEpoch;")
		firstAwait := strings.Index(fn, "await ")
		if capture == -1 || firstAwait == -1 || capture > firstAwait {
			t.Errorf("%s does not capture authEpoch before its first await", h.name)
		}
	}

	// The two secret-bearing completions check the epoch before the
	// side effect, not after it.
	setup := jsFunctionSlice(t, js, "async function handleTOTPSetup() {")
	if check, secret := strings.Index(setup, "if (!authEpochCurrent(epoch)) return;"),
		strings.Index(setup, "pendingTOTPSecret = data.secret;"); check == -1 || secret == -1 || check > secret {
		t.Error("handleTOTPSetup repopulates the TOTP secret before its epoch check")
	}
	export := jsFunctionSlice(t, js, "async function handleBackupExport() {")
	if blob, check, click := strings.Index(export, "await readBackupBlob(res)"),
		strings.LastIndex(export, "if (!authEpochCurrent(epoch)) return;"),
		strings.Index(export, "link.click();"); blob == -1 || check == -1 || click == -1 ||
		!(blob < check && check < click) {
		t.Error("handleBackupExport does not epoch-check between blob download and link.click()")
	}
}

// Round 17 (frontend): the modal Tab trap counted iframe/audio/
// video hosts as single stops, but their real stops live in the
// frame document / native-controls shadow DOM: wrapping happened
// at the wrong point and Escape inside a PDF iframe never reached
// the parent. Media hosts are now excluded from the trap list and
// the preview is bracketed by focus sentinels: native Tab walks
// the media stops, exits to Close or a sentinel, and the sentinel
// redirects back into the cycle. Cross-origin/PDF-viewer frames
// keep their own keys (documented limitation); same-origin frames
// forward Escape.
func TestPreviewMediaFocusSentinelsFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	html := readStatic17(t, "index.html")
	css := readStatic17(t, "style.css")

	trap := jsFunctionSlice(t, js, "function visibleFocusableElements(container) {")
	wantAll17(t, "visibleFocusableElements", trap,
		`el.matches("iframe, audio, video, [data-focus-sentinel]")`,
	)
	for _, banned := range []string{"summary, iframe", "audio[controls], video[controls], ' +"} {
		if strings.Contains(trap, banned) {
			t.Errorf("visibleFocusableElements still selects media hosts (%q)", banned)
		}
	}

	// Sentinels bracket preview-body and Close in DOM order.
	start := strings.Index(html, `data-focus-sentinel="start"`)
	body := strings.Index(html, `id="preview-body"`)
	closeBtn := strings.Index(html, `data-close-modal="preview-modal"`)
	end := strings.Index(html, `data-focus-sentinel="end"`)
	if start == -1 || body == -1 || closeBtn == -1 || end == -1 ||
		!(start < body && body < closeBtn && closeBtn < end) {
		t.Error("index.html preview sentinels do not bracket preview-body and Close in order")
	}
	wantAll17(t, "style.css", css, "[data-focus-sentinel] {")

	chrome := jsFunctionSlice(t, js, "function bindGlassModalChrome() {")
	wantAll17(t, "bindGlassModalChrome", chrome,
		`document.querySelectorAll("[data-focus-sentinel]")`,
		`sentinel.addEventListener("focus", () => {`,
		`sentinel.dataset.focusSentinel === "end"`,
		"#preview-body iframe, #preview-body audio[controls], #preview-body video[controls]",
		// Media preview: native Tab + sentinels own the cycle; the
		// container entry point is handled explicitly.
		`modal?.querySelector("iframe, audio[controls], video[controls]")`,
		"modal.contains(document.activeElement)",
		`document.activeElement.classList.contains("modal-content")`,
		"(e.shiftKey ? focusable[focusable.length - 1] : media)?.focus();",
		// Escape still closes the top modal from parent-document focus.
		`if (e.key !== "Escape") return;`,
		"closeTopModal();",
	)

	preview := jsFunctionSlice(t, js, "async function previewFile(file) {")
	wantAll17(t, "previewFile", preview,
		`el.addEventListener("load", () => {`,
		"el.contentDocument?.addEventListener(\"keydown\"",
		`e.key === "Escape" && activeGlassModalId === "preview-modal"`,
		"closePreview()",
	)
}
