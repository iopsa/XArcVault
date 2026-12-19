package app

import (
	"strings"
	"testing"
)

func wantAll24(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s missing %q", where, want)
		}
	}
}

// Round 24 (frontend, Low) #2: sign-in after an expired-session
// reload in folder B titled the root listing with B's path.
// folderHistory adopted B's path from history.state, the
// unauthenticated loadDirectory(B) early-returned without
// reconciling it, and handleLogin loaded the root
// (navigationFolderId was null) under B's path/entry — success
// titled the root "Index / <B path>", poisoned
// displayedFolderHistory, and opening C titled it "B / C". The
// unauthenticated branch now restores folderHistory/title from
// the displayed state like the failure branch, and handleLogin
// resets path/displayed state and replaceStates the entry to
// the root before loading it (mirroring the settings-save
// restart). No JS test harness, so pin the wiring like the
// round 16-23 tests.
func TestLoginAfterExpiredReloadFrontendWiring(t *testing.T) {
	js := readAppJS(t)

	load := jsFunctionSlice(t, js, "async function loadDirectory(folderId = null) {")
	unauthAt := strings.Index(load, "if (!isAuthenticated) {")
	fetchAt := strings.Index(load, "const res = await apiFetch(url, {\n      signal: abortController.signal, timeoutMs: 45000\n    })")
	if unauthAt == -1 || fetchAt == -1 || unauthAt > fetchAt {
		t.Fatal("loadDirectory has no unauthenticated branch before the fetch")
	}
	unauth := load[unauthAt:fetchAt]
	wantAll24(t, "loadDirectory unauthenticated branch", unauth,
		"folderHistory = displayedFolderHistory.map((entry) => ({ ...entry }));",
		"renderDirectoryTitle(displayedFolderHistory);",
		`createArchiveState("Sign in to open the admin panel", false, true)`,
	)
	// The restore happens before the branch returns, not after.
	if strings.Index(unauth, "folderHistory = displayedFolderHistory") >
		strings.Index(unauth, "return;") {
		t.Error("loadDirectory unauthenticated branch returns before restoring folderHistory")
	}

	login := jsFunctionSlice(t, js, "async function handleLogin(event) {")
	wantAll24(t, "handleLogin", login,
		"currentFolderId = null;",
		"folderHistory = [];",
		"displayedFolderId = null;",
		"displayedFolderHistory = [];",
		`history.replaceState({ folderHistory: [], currentFolderId: null }, "");`,
		"loadDirectory(null);",
	)
	// The root load no longer inherits whatever path/entry the
	// expired reload left behind.
	if strings.Contains(login, "loadDirectory(navigationFolderId());") {
		t.Error("handleLogin still loads navigationFolderId() under the stale path/entry")
	}
	// The reset lands after authentication succeeds and before
	// the root load, so a failed/cancelled attempt cannot wipe
	// the path and the load cannot title from it.
	authAt := strings.Index(login, "isAuthenticated = true;")
	resetAt := strings.Index(login, "folderHistory = [];")
	replaceAt := strings.Index(login, "history.replaceState(")
	loadAt := strings.Index(login, "loadDirectory(null);")
	if authAt == -1 || resetAt == -1 || replaceAt == -1 || loadAt == -1 ||
		!(authAt < resetAt && resetAt < replaceAt && replaceAt < loadAt) {
		t.Error("handleLogin does not reset path/entry between sign-in success and the root load")
	}
}

// Round 24 (frontend, Low) #3: the parent row was a dead click
// after a failed navigation plus a create/upload reload. In A,
// clicking B failed: the display stayed A under B's browser
// entry, and the post-operation reload re-rendered A (parent
// row included) under that entry. handleParentNavigation called
// history.back() unconditionally, landing on A's entry where
// popstate compared equal and no-oped. It now uses history.back()
// only when the current entry's target matches the
// displayed/navigation folder, and otherwise pops folderHistory
// and loads the parent directly — so the normal matching-entry
// case still goes through history (Back/Forward stay
// consistent) and the mismatched case navigates on first click.
func TestParentNavigationEntryMatchFrontendWiring(t *testing.T) {
	js := readAppJS(t)

	parent := jsFunctionSlice(t, js, "function handleParentNavigation() {")
	wantAll24(t, "handleParentNavigation", parent,
		"const state = history.state;",
		"state.folderHistory.length > 0",
		"(state.currentFolderId || null) === navigationFolderId()",
		"history.back();",
		"if (folderHistory.length > 0) {",
		"const prev = folderHistory.pop();",
		"loadDirectory(prev.id);",
	)
	// The unconditional back() is gone: it is gated on the
	// entry-match comparison, which precedes it.
	if strings.Contains(js, "if (history.state && history.state.folderHistory && history.state.folderHistory.length > 0) history.back();") {
		t.Error("handleParentNavigation still calls history.back() unconditionally")
	}
	matchAt := strings.Index(parent, "(state.currentFolderId || null) === navigationFolderId()")
	backAt := strings.Index(parent, "history.back();")
	popAt := strings.Index(parent, "folderHistory.pop()")
	if matchAt == -1 || backAt == -1 || popAt == -1 ||
		!(matchAt < backAt && backAt < popAt) {
		t.Error("handleParentNavigation does not gate history.back() on the entry match before the direct-pop fallback")
	}

	// The mismatch this guards against is still reachable by
	// design (round 23): a failed load restores the displayed
	// path while the entry keeps describing the failed folder,
	// and create/upload reload the navigation folder under it.
	load := jsFunctionSlice(t, js, "async function loadDirectory(folderId = null) {")
	wantAll24(t, "loadDirectory failure branch", load,
		"directoryLoadFailed = true;",
		"folderHistory = displayedFolderHistory.map((entry) => ({ ...entry }));",
	)
	if !strings.Contains(js, "loadDirectory(navigationFolderId());") {
		t.Error("post-operation reloads no longer refresh the navigation folder")
	}
}
