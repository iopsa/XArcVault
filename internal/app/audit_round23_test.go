package app

import (
	"strings"
	"testing"
)

func wantAll23(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s missing %q", where, want)
		}
	}
}

// Round 23 (frontend, Low) #1: a failed navigation left history
// and display inconsistent. Clicking folder B pushed B's history
// entry and folderHistory, the load failed, currentFolderId
// stayed on A and the pending target cleared — so Back to A
// compared equal in popstate, skipped the reload, and left B's
// error under A's entry; and creating a folder after the failed
// load captured A but the post-create reload titled A's listing
// from folderHistory still describing B. loadDirectory now
// tracks the displayed folder/path, restores folderHistory and
// the title from it on failure, flags the error display, and
// popstate reloads when the display is an error or does not
// match the history entry (the round 22 pending-target
// comparison still wins while a load runs). No JS test harness,
// so pin the wiring like the round 16-22 tests.
func TestFailedNavigationDisplayedStateFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	wantAll23(t, "app.js", js,
		"let displayedFolderId = null;",
		"let displayedFolderHistory = [];",
		"let directoryLoadFailed = false;",
		"function renderDirectoryTitle(pathHistory = folderHistory) {",
	)

	load := jsFunctionSlice(t, js, "async function loadDirectory(folderId = null) {")
	wantAll23(t, "loadDirectory", load,
		// The error flag clears when a load starts (so popstate
		// to the pending target stays a no-op, round 22) and is
		// set only by that load's failure.
		"directoryLoadFailed = false;",
		// Success records what is now displayed.
		"displayedFolderId = currentFolderId;",
		"displayedFolderHistory = folderHistory.map((entry) => ({ ...entry }));",
		"renderDirectoryTitle();",
		// Failure reconciles folderHistory/title with the
		// displayed folder and flags the error display.
		"directoryLoadFailed = true;",
		"currentListing = null;",
		"folderHistory = displayedFolderHistory.map((entry) => ({ ...entry }));",
		"renderDirectoryTitle(displayedFolderHistory);",
	)
	// The flag clears before the fetch and is set in the catch,
	// not on the success path.
	clear := strings.Index(load, "directoryLoadFailed = false;")
	fetch := strings.Index(load, "await apiFetch(url, {\n      signal: abortController.signal, timeoutMs: 45000\n    })")
	if clear == -1 || fetch == -1 || clear > fetch {
		t.Error("loadDirectory does not clear directoryLoadFailed before fetching")
	}
	catchAt := strings.Index(load, "} catch (err) {")
	set := strings.Index(load, "directoryLoadFailed = true;")
	if catchAt == -1 || set == -1 || set < catchAt {
		t.Error("loadDirectory does not flag the error display in its catch")
	}
	// The title is no longer computed inline from the live
	// folderHistory on success only.
	if strings.Contains(load, `folderHistory.map((entry) => entry.name).join`) {
		t.Error("loadDirectory still titles inline instead of renderDirectoryTitle")
	}

	// popstate reloads on an error display or a displayed/
	// history mismatch, not only on a pending-target change.
	popStart := strings.Index(js, `window.addEventListener("popstate"`)
	if popStart == -1 {
		t.Fatal("app.js has no popstate handler")
	}
	pop := js[popStart:]
	if end := strings.Index(pop, `window.addEventListener("message"`); end != -1 {
		pop = pop[:end]
	}
	wantAll23(t, "popstate", pop,
		"const targetFolderId = state.currentFolderId || null;",
		"if (targetFolderId !== navigationFolderId() || directoryLoadFailed ||",
		"(!pendingFolderLoad && targetFolderId !== displayedFolderId)) {",
		"loadDirectory(state.currentFolderId);",
	)

	// Sign-out/expiry clears the displayed state with the loaded
	// folder, so it cannot leak into the next session.
	reset := jsFunctionSlice(t, js, "function resetAuthedUi() {")
	wantAll23(t, "resetAuthedUi", reset,
		"displayedFolderId = null;",
		"displayedFolderHistory = [];",
		"directoryLoadFailed = false;",
	)

	// The settings-save root restart drops the old tree's
	// displayed path, so a failed root reload cannot restore it
	// as the title/history.
	saveSettings := jsFunctionSlice(t, js, "async function handleSaveSettings(event) {")
	wantAll23(t, "handleSaveSettings", saveSettings,
		"displayedFolderId = null;",
		"displayedFolderHistory = [];",
	)
}

// Round 23 (frontend, Low) #2: the openWizard settings prefill
// only checked wizardSeq, so a slow GET landing after the admin
// typed (or validated) overwrote the client ID/redirect URI,
// unbound the validated snapshot, and bounced Save back to
// revalidation. Credential inputs now mark themselves dirty on
// edit (programmatic sets fire no input event), prefill fills
// only untouched fields, and it drops entirely once a validated
// snapshot exists or a validate/save is running.
func TestWizardPrefillOnlyUntouchedFieldsFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	wantAll23(t, "app.js", js,
		"const wizardDirtyInputIds = new Set();",
	)

	// Typing marks the field dirty, alongside the round 22
	// snapshot unbinding in the same handler.
	bind := jsFunctionSlice(t, js, "function bindUiHandlers() {")
	wantAll23(t, "bindUiHandlers", bind,
		"wizardDirtyInputIds.add(id);",
	)

	open := jsFunctionSlice(t, js, "async function openWizard() {")
	wantAll23(t, "openWizard", open,
		// Fresh generation: every field is untouched again.
		"wizardDirtyInputIds.clear();",
		// Prefill drops over a validated snapshot or a running
		// operation, and otherwise fills only untouched fields;
		// the redirect suggestion moves only with its field.
		"if (wizardValidatedPayload || wizardOperationToken !== 0) return;",
		`if (data.client_id && !wizardDirtyInputIds.has("wizard-client-id")) {`,
		`if (data.redirect_uri && !wizardDirtyInputIds.has("wizard-redirect-uri")) {`,
		"if (suggestionEl) suggestionEl.textContent = data.redirect_uri;",
	)
	// The snapshot/operation check happens after the parse,
	// before any field is written.
	guard := strings.Index(open, "if (wizardValidatedPayload || wizardOperationToken !== 0) return;")
	write := strings.Index(open, `document.getElementById("wizard-client-id").value = data.client_id;`)
	if guard == -1 || write == -1 || guard > write {
		t.Error("openWizard prefill does not check snapshot/operation before writing fields")
	}
	// No unguarded prefill writes remain.
	if strings.Contains(open, "if (data.client_id) document") ||
		strings.Contains(open, "if (data.redirect_uri) {") {
		t.Error("openWizard still prefills a field without the dirty check")
	}
}

// Round 23 (frontend, Low) #3: wizard validate could overlap
// save via Back, defeating the input lock. During a save,
// wizard-back-3 stayed enabled; Back -> Validate overlapped it,
// the save's finally re-enabled the inputs mid-validation
// (edits then invalidated nothing), and validation enabled Save
// for mismatched inputs; mirrored, a validate landing after a
// successful save re-enabled Save with the secret wiped. A
// shared operation token now admits one validate/save at a
// time, claiming locks Back/step navigation, each operation
// disables the other's button, and only the token owner
// unlocks — close/reopen revokes the token, so a stale finally
// cannot unlock a newer operation. The round 22 snapshot
// semantics and failed-save retry are preserved.
func TestWizardValidateSaveOperationLockFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	wantAll23(t, "app.js", js,
		"let wizardOperationSeq = 0;",
		"let wizardOperationToken = 0;",
		"const WIZARD_NAV_BUTTON_IDS = [",
		`"wizard-cancel-1", "wizard-next-1", "wizard-back-2", "wizard-back-3"`,
		"function setWizardNavDisabled(disabled) {",
		"function claimWizardOperation() {",
		"function releaseWizardOperation(token) {",
	)

	claim := jsFunctionSlice(t, js, "function claimWizardOperation() {")
	wantAll23(t, "claimWizardOperation", claim,
		"if (wizardOperationToken !== 0) return 0;",
		"wizardOperationToken = ++wizardOperationSeq;",
		"setWizardNavDisabled(true);",
		"return wizardOperationToken;",
	)
	release := jsFunctionSlice(t, js, "function releaseWizardOperation(token) {")
	wantAll23(t, "releaseWizardOperation", release,
		"if (token === 0 || token !== wizardOperationToken) return false;",
		"wizardOperationToken = 0;",
		"setWizardNavDisabled(false);",
		"return true;",
	)
	// Unlocking navigation never enables Next unchecked.
	nav := jsFunctionSlice(t, js, "function setWizardNavDisabled(disabled) {")
	wantAll23(t, "setWizardNavDisabled", nav,
		`id === "wizard-next-1"`,
		`!document.getElementById("wizard-prepare-check")?.checked`,
	)
	// The prepare checkbox cannot re-enable Next mid-operation.
	bind := jsFunctionSlice(t, js, "function bindUiHandlers() {")
	wantAll23(t, "bindUiHandlers", bind,
		"!e.target.checked || wizardOperationToken !== 0;",
	)

	// Close revokes the token and unlocks navigation; reopen
	// starts with no operation and usable navigation.
	closeFn := jsFunctionSlice(t, js, "function closeWizardModal() {")
	wantAll23(t, "closeWizardModal", closeFn,
		"wizardOperationToken = 0;",
		"setWizardNavDisabled(false);",
	)
	open := jsFunctionSlice(t, js, "async function openWizard() {")
	wantAll23(t, "openWizard", open,
		"wizardOperationToken = 0;",
		"setWizardNavDisabled(false);",
	)

	validate := jsFunctionSlice(t, js, "async function validateWizardCredentials() {")
	wantAll23(t, "validateWizardCredentials", validate,
		"const operationToken = claimWizardOperation();",
		"if (!operationToken) return;",
		"saveBtn.disabled = true;",
		"const ownsOperation = releaseWizardOperation(operationToken);",
		"if (ownsOperation || sessionExpired) {",
	)
	// Validation claims before touching the snapshot/controls,
	// so it cannot start over a running save.
	if strings.Index(validate, "claimWizardOperation()") >
		strings.Index(validate, "wizardValidatedPayload = null;") {
		t.Error("validateWizardCredentials claims the operation after unbinding the snapshot")
	}

	save := jsFunctionSlice(t, js, "async function saveWizardCredentials() {")
	wantAll23(t, "saveWizardCredentials", save,
		"const operationToken = claimWizardOperation();",
		"if (!operationToken) return;",
		// The snapshot mismatch path releases the claim before
		// stepping back, so navigation is usable again.
		"releaseWizardOperation(operationToken);",
		"goWizardStep(2);",
		// Save disables Validate for its whole run and restores
		// it only as the token owner (or on its own expiry).
		"validateBtn.disabled = true;",
		"const ownsOperation = releaseWizardOperation(operationToken);",
		"if (ownsOperation || sessionExpired) {",
		"validateBtn.disabled = false;",
		// Failed-save retry (round 22): Save re-enables only
		// while the snapshot still matches.
		"btn.disabled = !wizardPayloadMatches(wizardCredentialPayload(), wizardValidatedPayload);",
	)
	// Save claims before the snapshot compare, so a save
	// attempted during validation cannot toast/step back under
	// it; the mismatch release precedes the step back.
	if strings.Index(save, "claimWizardOperation()") >
		strings.Index(save, "if (!wizardPayloadMatches(payload, wizardValidatedPayload)) {") {
		t.Error("saveWizardCredentials claims the operation after the snapshot compare")
	}
	if strings.Index(save, "releaseWizardOperation(operationToken);") >
		strings.Index(save, "goWizardStep(2);") {
		t.Error("saveWizardCredentials steps back before releasing the operation")
	}
}

// Round 23 (frontend, Low) #4: ensureArchiveFolder seeded the
// folder cache after sign-out/reset — a successful create
// response unconditionally archiveFolderCache.set, so a reset
// mid-request cleared the cache and the late response re-seeded
// the dead session's folder ID for the next sign-in to reuse
// without a server find-or-create; the busy-retry branch also
// wrote queue status text before any epoch check. Both writes
// are now epoch-guarded, mirroring handleCreateFolder, and the
// upload loop's own epoch check ends the queue gracefully.
func TestEnsureArchiveFolderEpochGuardFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	ensure := jsFunctionSlice(t, js, "async function ensureArchiveFolder(parentId, name, uploadLoopId = 0) {")
	wantAll23(t, "ensureArchiveFolder", ensure,
		"const epoch = authEpoch;",
		"if (!authEpochCurrent(epoch)) {",
		`throw new Error("Signed out while waiting to retry.");`,
		"if (authEpochCurrent(epoch)) {",
		"archiveFolderCache.set(cacheKey, { id: data.folder.id, at: Date.now() });",
		"return data.folder.id;",
	)
	// The busy branch checks the epoch before writing queue
	// status text.
	epochCheck := strings.Index(ensure, "if (!authEpochCurrent(epoch)) {")
	status := strings.Index(ensure, "updateArchiveQueueStatus(")
	if epochCheck == -1 || status == -1 || epochCheck > status {
		t.Error("ensureArchiveFolder writes queue status before the epoch check")
	}
	// The cache seed is inside the epoch guard, not bare.
	if strings.Contains(ensure, "\n    archiveFolderCache.set(cacheKey") {
		t.Error("ensureArchiveFolder still seeds the folder cache unconditionally")
	}
	seedGuard := strings.Index(ensure, "if (authEpochCurrent(epoch)) {")
	seed := strings.Index(ensure, "archiveFolderCache.set(cacheKey")
	if seedGuard == -1 || seed == -1 || seedGuard > seed {
		t.Error("ensureArchiveFolder cache seed is not epoch-guarded")
	}

	// The upload loop still stops on the epoch change after
	// resolving the folder, so returning the ID cannot upload
	// (or hang) under a newer session.
	queue := jsFunctionSlice(t, js, "async function processArchiveUploadQueue() {")
	wantAll23(t, "processArchiveUploadQueue", queue,
		"const folderId = await resolveArchiveUploadFolderId(item.relativePath, item.file.name, item.destinationFolderId, loopId);",
		"if (epoch !== authEpoch || !isAuthenticated) break;",
	)
}

// Round 23 (frontend, Low) #5: connectGoogleDrive's completion
// was not epoch-guarded — signing out (and possibly back in)
// while the step-up prompt/fetch ran let it navigate the
// pre-opened popup, toast, and start a quota refresh poll under
// the newer session. It now captures the epoch at entry, drops
// a stale completion (closing the popup silently), stops the
// poll on an epoch change, and still reports the expiry it
// itself detected via sessionExpired, mirroring
// removeStorageAccount (round 22).
func TestConnectGoogleDriveEpochGuardFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	connect := jsFunctionSlice(t, js, "async function connectGoogleDriveOnce(loginHint) {")
	wantAll23(t, "connectGoogleDrive", connect,
		"const epoch = authEpoch;",
		"let sessionExpired = false;",
		"const res = await fetchWithStepUp(url.toString(), {});",
		"if (!authEpochCurrent(epoch)) {",
		"if (popup && !popup.closed) popup.close();",
		"if (res.status === 401) {",
		"sessionExpired = true;",
		"clearExpiredSession();",
		"if (authEpochCurrent(epoch) || sessionExpired) {",
	)
	// The epoch is captured before the fetch, and no tab is
	// pre-opened: the Google tab opens only after the step-up
	// prompt + fetch succeed. The stale check precedes the 401
	// handling, so a stale 401 cannot clear a newer session.
	if strings.Index(connect, "const epoch = authEpoch;") >
		strings.Index(connect, "const res = await fetchWithStepUp") {
		t.Error("connectGoogleDrive captures the epoch after the fetch")
	}
	if strings.Contains(connect, "about:blank") {
		t.Error("connectGoogleDrive pre-opens a blank tab before the step-up prompt")
	}
	if strings.Index(connect, "if (!authEpochCurrent(epoch)) {") >
		strings.Index(connect, "clearExpiredSession();") {
		t.Error("connectGoogleDrive can clear a newer session on a stale 401")
	}
	// Both awaits (fetch and body parse) are epoch-checked
	// before the popup is navigated or a toast shows.
	if n := strings.Count(connect, "if (!authEpochCurrent(epoch)) {"); n != 3 {
		t.Errorf("connectGoogleDrive has %d stale-epoch checks, want 3 (fetch, parse, poll)", n)
	}
	parse := strings.Index(connect, "const data = await readJsonOrEmpty(res);")
	navigate := strings.Index(connect, `popup = window.open(oauthUrl, "_blank");`)
	if parse == -1 || navigate == -1 ||
		!strings.Contains(connect[parse:navigate], "if (!authEpochCurrent(epoch)) {") {
		t.Error("connectGoogleDrive does not epoch-check after the parse, before navigating the popup")
	}
	// The quota poll stops on an epoch change instead of
	// refreshing under a newer session, and no longer keys off
	// isAuthenticated alone.
	wantAll23(t, "connectGoogleDrive poll", connect,
		"const poll = setInterval(() => {",
		"clearInterval(poll);",
		"refreshAccountHealthOrQuota(true);",
	)
	if strings.Contains(connect, "if (isAuthenticated) loadStoragePoolQuota();") {
		t.Error("connectGoogleDrive poll still refreshes quota for any authenticated session")
	}
	poll := connect[strings.Index(connect, "const poll = setInterval"):]
	if strings.Index(poll, "if (!authEpochCurrent(epoch)) {") >
		strings.Index(poll, "refreshAccountHealthOrQuota(true);") {
		t.Error("connectGoogleDrive poll refreshes quota before the epoch check")
	}
}
