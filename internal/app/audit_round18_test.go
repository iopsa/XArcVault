package app

import (
	"strings"
	"testing"
)

func wantAll18(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s missing %q", where, want)
		}
	}
}

// Round 18 (frontend): a settings save had no epoch/sequence
// guard and left Cancel/Logout enabled, so closing Settings and
// signing out (or expiry elsewhere) under a save let its
// completion toast/close/reload into the signed-out or a newer
// session's panel, its 409 dialog could reopen Settings there,
// and a stale 401 could clear the newer session. A second save
// was also refused silently. Cancel/Logout/wizard are now
// disabled, user-initiated close/logout refuse, every completion
// re-checks epoch+settingsSeq, and the second save toasts.
func TestSettingsSaveEpochGuardFrontendWiring(t *testing.T) {
	js := readAppJS(t)

	save := jsFunctionSlice(t, js, "async function handleSaveSettings(event) {")
	wantAll18(t, "handleSaveSettings", save,
		"if (settingsSaveInFlight) {",
		`toast("Wait for settings to finish saving before saving again.", "info");`,
		"const epoch = authEpoch;",
		"const seq = settingsSeq;",
		"const saveCurrent = () => authEpochCurrent(epoch) && seq === settingsSeq;",
		`["settings-cancel-btn", "auth-btn", "launch-wizard-btn"]`,
		"blockedBtns.forEach((blocked) => { blocked.disabled = true; });",
		"blockedBtns.forEach((blocked) => { blocked.disabled = false; });",
		// Own completion closes Settings past the in-flight guard.
		"closeSettingsModal(true);",
		"if (authEpochCurrent(epoch)) window.location.reload();",
		"if (saveCurrent() || sessionExpired) {",
	)
	// Epoch/seq are captured before the request, and the
	// completion is re-checked after the fetch, after the body
	// read, and after the 409 confirm.
	capture := strings.Index(save, "const epoch = authEpoch;")
	send := strings.Index(save, "fetchWithStepUp")
	if capture == -1 || send == -1 || capture > send {
		t.Error("handleSaveSettings does not capture epoch/seq before sending")
	}
	if n := strings.Count(save, "if (!saveCurrent()) return;"); n < 3 {
		t.Errorf("handleSaveSettings has %d saveCurrent completion checks, want >= 3", n)
	}
	confirm := strings.Index(save, "await showConfirmDialog")
	reopen := strings.Index(save, "openSettingsModal();")
	checkAfterConfirm := strings.Index(save[confirm:], "if (!saveCurrent()) return;")
	if confirm == -1 || reopen == -1 || checkAfterConfirm == -1 ||
		confirm+checkAfterConfirm > reopen {
		t.Error("409 reload is not epoch/seq-checked between confirm and reopen")
	}
	// The stale-401 guard runs before clearExpiredSession.
	stale := strings.Index(save, "if (!saveCurrent()) return;")
	clear := strings.Index(save, "clearExpiredSession();")
	if stale == -1 || clear == -1 || stale > clear {
		t.Error("handleSaveSettings clears the session before its stale check")
	}

	closeSettings := jsFunctionSlice(t, js, "function closeSettingsModal(force = false) {")
	wantAll18(t, "closeSettingsModal", closeSettings,
		"if ((securityActionInFlight || settingsSaveInFlight) && !force) return false;",
	)
	logout := jsFunctionSlice(t, js, "async function handleLogout() {")
	wantAll18(t, "handleLogout", logout,
		"if (securityActionInFlight || settingsSaveInFlight) return;",
	)
}

// Round 18 (frontend): login had no in-flight guard, so a double
// submit ran two verifications and the second could fail/consume
// the TOTP code the first accepted. One attempt at a time, submit
// disabled for its whole run (totp_required prompt included),
// re-enabled in finally.
func TestLoginInFlightGuardFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	html := readStatic17(t, "index.html")
	wantAll18(t, "index.html", html, `id="auth-submit-btn"`)
	wantAll18(t, "app.js", js, "let loginInFlight = false;")

	login := jsFunctionSlice(t, js, "async function handleLogin(event) {")
	wantAll18(t, "handleLogin", login,
		"if (loginInFlight) return;",
		"loginInFlight = true;",
		`document.getElementById("auth-submit-btn")`,
		"btn.disabled = true;",
		"loginInFlight = false;",
		"btn.disabled = false;",
	)
	guard := strings.Index(login, "if (loginInFlight) return;")
	claim := strings.Index(login, "loginInFlight = true;")
	send := strings.Index(login, "/api/auth/login")
	if guard == -1 || claim == -1 || send == -1 || !(guard < claim && claim < send) {
		t.Error("handleLogin order is not guard -> claim -> send")
	}
}

// Round 18 (frontend): downloadAdminFile clicked the ticket link
// whenever the ticket arrived, even after sign-out under it. The
// epoch is captured up front and re-checked after each await and
// immediately before link.click(); a stale 401 cannot clear a
// newer session and no error toast lands in a signed-out panel.
func TestDownloadAdminFileEpochGuardFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	download := jsFunctionSlice(t, js, "async function downloadAdminFile(file) {")
	wantAll18(t, "downloadAdminFile", download,
		"const epoch = authEpoch;",
		"if (authEpochCurrent(epoch) || sessionExpired) {",
	)
	capture := strings.Index(download, "const epoch = authEpoch;")
	send := strings.Index(download, "/ticket")
	if capture == -1 || send == -1 || capture > send {
		t.Error("downloadAdminFile does not capture authEpoch before the ticket request")
	}
	ticket := strings.Index(download, "if (!data.ticket)")
	check := strings.LastIndex(download, "if (!authEpochCurrent(epoch))")
	click := strings.Index(download, "link.click();")
	if ticket == -1 || check == -1 || click == -1 || !(ticket < check && check < click) {
		t.Error("downloadAdminFile does not epoch-check between ticket and link.click()")
	}
	// Nothing awaits between the final check and the click.
	if strings.Contains(download[check:click], "await ") {
		t.Error("downloadAdminFile awaits between its final epoch check and link.click()")
	}
}

// Round 18 (frontend): Escape during IME composition closed the
// modal instead of cancelling the composition, and the text
// preview <pre> overflowed without being focusable, so keyboard
// users could not scroll it.
func TestEscapeIMEAndTextPreviewFrontendWiring(t *testing.T) {
	js := readAppJS(t)

	chrome := jsFunctionSlice(t, js, "function bindGlassModalChrome() {")
	esc := strings.Index(chrome, `if (e.key !== "Escape") return;`)
	ime := strings.Index(chrome, "if (e.isComposing) return;")
	closeTop := strings.Index(chrome, "closeTopModal();")
	if esc == -1 || ime == -1 || closeTop == -1 || !(esc < ime && ime < closeTop) {
		t.Error("Escape handler is not IME-guarded before closeTopModal")
	}

	preview := jsFunctionSlice(t, js, "async function previewFile(file) {")
	wantAll18(t, "previewFile", preview,
		"!e.isComposing",
		`el = document.createElement("pre");`,
		"el.tabIndex = 0;",
		`el.setAttribute("aria-label", file.name);`,
	)
}
