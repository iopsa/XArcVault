package app

import (
	"strings"
	"testing"
)

func wantAll20(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s missing %q", where, want)
		}
	}
}

// Round 20 (frontend, Low): the initial /api/auth/me probe ran
// after the UI handlers were bound, but its answer was applied
// unconditionally. A sign-in completing while it was in flight
// was signed back out in the UI by the stale pre-login 401, and
// a sign-out/expiry or a cancelled sign-in (whose issued session
// handleLogin revokes) was undone in the UI by a stale 200
// resurrecting authenticated state for a dead session. The probe
// now captures authEpoch and loginEpoch before the fetch and
// applies its result — success or error — only if both are
// unchanged; the initial sync/loads still run against the
// current state. No JS test harness, so pin the wiring like the
// round 16/17/18/19 tests.
func TestInitialAuthMeEpochGuardFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	init := jsFunctionSlice(t, js, `document.addEventListener("DOMContentLoaded", async () => {`)
	wantAll20(t, "DOMContentLoaded", init,
		"const initialAuthEpoch = authEpoch;",
		"const initialLoginEpoch = loginEpoch;",
		"initialAuthEpoch === authEpoch && initialLoginEpoch === loginEpoch;",
		`const me = await apiFetch(AUTH_URL + "/api/auth/me", { timeoutMs: 15000 });`,
		"if (initialAuthCurrent()) isAuthenticated = me.ok;",
		"if (initialAuthCurrent()) isAuthenticated = false;",
		// The initial sync/loads still run, against current state.
		"checkAuthStatus();",
		"loadDirectory(history.state.currentFolderId || null);",
		"if (isAuthenticated) refreshAccountHealthOrQuota(true);",
	)

	// Both epochs are captured before the fetch is sent, and the
	// handlers are bound before the capture (the race window the
	// guard exists for).
	bind := strings.Index(init, "bindUiHandlers();")
	captureAuth := strings.Index(init, "const initialAuthEpoch = authEpoch;")
	captureLogin := strings.Index(init, "const initialLoginEpoch = loginEpoch;")
	fetch := strings.Index(init, `apiFetch(AUTH_URL + "/api/auth/me", { timeoutMs: 15000 })`)
	if bind == -1 || captureAuth == -1 || captureLogin == -1 || fetch == -1 ||
		!(bind < captureAuth && captureAuth < fetch && captureLogin < fetch) {
		t.Error("DOMContentLoaded order is not bind handlers -> capture epochs -> fetch /api/auth/me")
	}

	// No unguarded application of the probe result: each
	// assignment appears exactly once, in its guarded form.
	if strings.Count(init, "isAuthenticated = me.ok;") != 1 ||
		strings.Count(init, "if (initialAuthCurrent()) isAuthenticated = me.ok;") != 1 {
		t.Error("probe success is applied outside the epoch guard")
	}
	if strings.Count(init, "isAuthenticated = false;") != 1 ||
		strings.Count(init, "if (initialAuthCurrent()) isAuthenticated = false;") != 1 {
		t.Error("probe error is applied outside the epoch guard")
	}

	// The sync/loads run after the guarded probe, so a stale
	// answer still leaves the panel synced to the current state
	// (e.g. a cancelled first sign-in gets its directory load).
	probe := strings.Index(init, "if (initialAuthCurrent()) isAuthenticated = false;")
	sync := strings.Index(init, "checkAuthStatus();")
	load := strings.Index(init, "loadDirectory(history.state.currentFolderId || null);")
	if probe == -1 || sync == -1 || load == -1 || !(probe < sync && sync < load) {
		t.Error("initial sync/loads do not follow the guarded probe")
	}

	// The guard is only meaningful while the transitions it
	// watches keep bumping their epoch: login success and
	// resetAuthedUi bump authEpoch, closing the auth modal
	// mid-login bumps loginEpoch (round 19).
	login := jsFunctionSlice(t, js, "async function handleLogin(event) {")
	bump := strings.Index(login, "authEpoch++;")
	authed := strings.Index(login, "isAuthenticated = true;")
	if bump == -1 || authed == -1 || bump > authed {
		t.Error("handleLogin does not bump authEpoch before entering authenticated state")
	}
	reset := jsFunctionSlice(t, js, "function resetAuthedUi() {")
	wantAll20(t, "resetAuthedUi", reset, "authEpoch++;")
	closeAuth := jsFunctionSlice(t, js, "function closeAuthModal(cancelInFlightLogin = true) {")
	wantAll20(t, "closeAuthModal", closeAuth,
		"if (loginInFlight && cancelInFlightLogin) loginEpoch++;")
}
