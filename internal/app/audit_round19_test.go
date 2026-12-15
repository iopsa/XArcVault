package app

import (
	"strings"
	"testing"
)

func wantAll19(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s missing %q", where, want)
		}
	}
}

// Round 19 (frontend, Low): the auth modal could be closed
// (Cancel, Escape, backdrop) while a login attempt was in flight,
// but the attempt ignored the close: on success it signed the
// admin in anyway (authenticated UI, success toast, loads), a
// totp_required answer unhid/focused the code field in the closed
// modal, and a failure toasted after the cancel. Closing mid-
// flight now bumps a login cancel epoch the attempt captured up
// front; a stale completion is discarded, and a session the
// server already issued is revoked by an immediate logout before
// the single-flight flag is released, so no newer login can be
// killed by it. No JS test harness, so pin the wiring like the
// round 16/17/18 tests.
func TestLoginCancelEpochClosePathsFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	wantAll19(t, "app.js", js, "let loginEpoch = 0;")

	// The bump lives in closeAuthModal, guarded on an attempt
	// actually running, so every close path cancels exactly the
	// in-flight attempt and a plain open/close moves nothing.
	closeAuth := jsFunctionSlice(t, js, "function closeAuthModal(cancelInFlightLogin = true) {")
	wantAll19(t, "closeAuthModal", closeAuth,
		"if (loginInFlight && cancelInFlightLogin) loginEpoch++;",
		`clearFieldValue("password");`,
		`closeGlassModal("auth-modal");`,
	)
	bump := strings.Index(closeAuth, "loginEpoch++;")
	hide := strings.Index(closeAuth, `closeGlassModal("auth-modal");`)
	if bump == -1 || hide == -1 || bump > hide {
		t.Error("closeAuthModal does not bump loginEpoch before hiding")
	}

	// Escape/backdrop reach closeAuthModal through closeModalById
	// with the default (cancelling) argument, and Cancel reaches it
	// through toggleAuthModal; neither path may pass false.
	byID := jsFunctionSlice(t, js, "function closeModalById(id, force = false) {")
	wantAll19(t, "closeModalById", byID,
		`else if (id === "auth-modal") closeAuthModal();`,
	)
	toggle := jsFunctionSlice(t, js, "function toggleAuthModal() {")
	wantAll19(t, "toggleAuthModal", toggle, "closeAuthModal();")
	if strings.Contains(toggle, "closeAuthModal(false)") {
		t.Error("toggleAuthModal (Cancel path) must not skip the login cancel")
	}
	bind := jsFunctionSlice(t, js, "function bindUiHandlers() {")
	wantAll19(t, "bindUiHandlers", bind,
		`document.getElementById("auth-cancel-btn")?.addEventListener("click", toggleAuthModal);`,
	)
	// Escape and backdrop both funnel into closeModalById.
	chrome := jsFunctionSlice(t, js, "function bindGlassModalChrome() {")
	wantAll19(t, "bindGlassModalChrome", chrome,
		"closeModalById(id);",
		"closeTopModal();",
	)
}

func TestLoginCancelledCompletionDiscardedFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	login := jsFunctionSlice(t, js, "async function handleLogin(event) {")
	wantAll19(t, "handleLogin", login,
		"const epoch = loginEpoch;",
		"const loginCancelled = () => epoch !== loginEpoch;",
		// Cancelled success revokes the issued session and reports
		// honestly when revocation fails.
		`const out = await apiFetch(AUTH_URL + "/api/auth/logout", { method: "POST" });`,
		"revoked = out.ok;",
		`toast("Sign-in cancelled.", "info");`,
		`toast("Sign-in was cancelled, but the session could not be revoked. Reload the page and sign out.", "error");`,
		// Own success close does not cancel itself; a cancelled
		// failure does not toast.
		"closeAuthModal(false);",
		"if (!loginCancelled()) showSuccessModal(err.message, true);",
	)

	// The epoch is captured after claiming the single-flight flag
	// and before the request is sent.
	claim := strings.Index(login, "loginInFlight = true;")
	capture := strings.Index(login, "const epoch = loginEpoch;")
	send := strings.Index(login, "/api/auth/login")
	if claim == -1 || capture == -1 || send == -1 ||
		!(claim < capture && capture < send) {
		t.Error("handleLogin order is not claim -> capture epoch -> send")
	}

	// totp_required: the cancel check runs before the code field
	// is unhidden/focused (no session exists yet to revoke).
	totp := strings.Index(login, "if (data.totp_required) {")
	totpCancel := strings.Index(login, "if (loginCancelled()) return;")
	unhide := strings.Index(login, `document.getElementById("totp-login-group")?.classList.remove("hidden");`)
	if totp == -1 || totpCancel == -1 || unhide == -1 ||
		!(totp < totpCancel && totpCancel < unhide) {
		t.Error("totp_required prompt is not cancel-checked before unhiding the code field")
	}

	// Cancelled success: the logout runs, and returns, before any
	// authenticated state is entered — isAuthenticated and the
	// success close only appear after the cancel branch.
	cancelBranch := strings.Index(login, "if (loginCancelled()) {")
	logout := strings.Index(login, "/api/auth/logout")
	authed := strings.Index(login, "isAuthenticated = true;")
	if cancelBranch == -1 || logout == -1 || authed == -1 ||
		!(cancelBranch < logout && logout < authed) {
		t.Error("cancelled login does not log out before entering authenticated state")
	}
	if strings.Count(login, "isAuthenticated = true;") != 1 {
		t.Error("handleLogin sets isAuthenticated outside the uncancelled success path")
	}

	// The single-flight flag is released in finally, after the
	// cancel branch's logout await, so the logout cannot race a
	// newer login.
	release := strings.Index(login, "loginInFlight = false;")
	if release == -1 || logout == -1 || release < logout {
		t.Error("loginInFlight is released before the cancelled-session logout")
	}
}
