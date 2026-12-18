package app

import (
	"strings"
	"testing"
)

func wantAll22(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s missing %q", where, want)
		}
	}
}

// Round 22 (frontend, Low) #1: currentFolderId only moved when a
// directory load succeeded, so during a navigation load it still
// named the folder being left. popstate compared the history
// entry against it, so Back to the folder being left was ignored
// and the pending load then landed on the folder history had
// left; folder creation and upload submitted during the load
// likewise targeted the folder being left. loadDirectory now
// records the pending target (a flag distinguishes pending root
// from no load), popstate compares against navigationFolderId(),
// create/upload capture it, reloads refresh it instead of
// superseding the pending navigation, and resetAuthedUi clears
// it (the invalidated load's finally cannot). No JS test
// harness, so pin the wiring like the round 16-21 tests.
func TestNavigationPendingTargetFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	wantAll22(t, "app.js", js,
		"let pendingFolderId = null;",
		"let pendingFolderLoad = false;",
		"return pendingFolderLoad ? pendingFolderId : currentFolderId;",
	)

	load := jsFunctionSlice(t, js, "async function loadDirectory(folderId = null) {")
	wantAll22(t, "loadDirectory", load,
		"pendingFolderId = folderId || null;",
		"pendingFolderLoad = true;",
		// Only the latest load clears the pending target, so a
		// superseded load cannot erase its replacement's target.
		"if (seq === directorySeq) {",
		"pendingFolderId = null;",
		"pendingFolderLoad = false;",
	)
	// The pending target is recorded before the fetch is sent.
	record := strings.Index(load, "pendingFolderLoad = true;")
	fetch := strings.Index(load, "await apiFetch(url, { signal: abortController.signal })")
	if record == -1 || fetch == -1 || record > fetch {
		t.Error("loadDirectory does not record the pending target before fetching")
	}

	// popstate lives in the DOMContentLoaded handler, not a
	// top-level function; slice its handler out by markers.
	popStart := strings.Index(js, `window.addEventListener("popstate"`)
	if popStart == -1 {
		t.Fatal("app.js has no popstate handler")
	}
	pop := js[popStart:]
	if end := strings.Index(pop, `window.addEventListener("message"`); end != -1 {
		pop = pop[:end]
	}
	wantAll22(t, "popstate", pop,
		"folderHistory = state.folderHistory || [];",
		"const targetFolderId = state.currentFolderId || null;",
		"if (targetFolderId !== navigationFolderId() || directoryLoadFailed ||",
		"loadDirectory(state.currentFolderId);",
	)
	if strings.Contains(pop, "!== currentFolderId") {
		t.Error("popstate still compares against currentFolderId, ignoring Back during a load")
	}

	// Create and upload capture the pending-aware target at
	// submit; neither reads the lagging currentFolderId.
	create := jsFunctionSlice(t, js, "async function handleCreateFolder(event) {")
	wantAll22(t, "handleCreateFolder", create,
		"const parentId = navigationFolderId();",
		"loadDirectory(navigationFolderId());",
	)
	upload := jsFunctionSlice(t, js, "function handleUpload(event) {")
	wantAll22(t, "handleUpload", upload,
		"const destinationFolderId = navigationFolderId();",
		"archiveUploadQueue.push(...items.map((item) => ({ ...item, destinationFolderId })));",
	)
	for name, body := range map[string]string{"handleCreateFolder": create, "handleUpload": upload} {
		if strings.Contains(body, "= currentFolderId") {
			t.Errorf("%s captures currentFolderId directly, want navigationFolderId()", name)
		}
	}

	// No reload supersedes a pending navigation by reloading the
	// folder being left.
	if strings.Contains(js, "loadDirectory(currentFolderId)") {
		t.Error("a reload still targets currentFolderId instead of navigationFolderId()")
	}

	// Sign-out/expiry clears the pending target with the loaded
	// folder, so it cannot leak into the next session.
	reset := jsFunctionSlice(t, js, "function resetAuthedUi() {")
	wantAll22(t, "resetAuthedUi", reset,
		"currentFolderId = null;",
		"pendingFolderId = null;",
		"pendingFolderLoad = false;",
	)
}

// Round 22 (frontend, Low) #2: wizard validation enabled Save for
// whatever the credential inputs held at click time, so editing
// a credential during or after validation saved values Google
// never checked; and validate/save catch/finally touched the
// controls unguarded, so a completion landing after the wizard
// was closed and reopened could disable the new generation's
// Save or re-enable it before anything was validated. A
// successful validation now snapshots the exact payload, inputs
// lock during validate/save, editing clears the snapshot and
// disables Save, saving re-compares before sending, and every
// catch/finally is wizardSeq-guarded (the expiry the attempt
// itself detected still reports).
func TestWizardValidationBindsSavedCredentialsFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	wantAll22(t, "app.js", js,
		"let wizardValidatedPayload = null;",
		"const WIZARD_CREDENTIAL_INPUT_IDS = [",
		`"wizard-client-id", "wizard-client-secret", "wizard-redirect-uri"`,
	)

	// Editing any credential input unbinds the snapshot.
	bind := jsFunctionSlice(t, js, "function bindUiHandlers() {")
	wantAll22(t, "bindUiHandlers", bind,
		"WIZARD_CREDENTIAL_INPUT_IDS.forEach((id) => {",
		`document.getElementById(id)?.addEventListener("input", () => {`,
		"!wizardPayloadMatches(wizardCredentialPayload(), wizardValidatedPayload)",
		"wizardValidatedPayload = null;",
		`document.getElementById("wizard-save-btn").disabled = true;`,
	)

	// Close clears the snapshot; reopen starts unbound with
	// usable inputs and Save disabled.
	closeFn := jsFunctionSlice(t, js, "function closeWizardModal() {")
	wantAll22(t, "closeWizardModal", closeFn, "wizardValidatedPayload = null;")
	open := jsFunctionSlice(t, js, "async function openWizard() {")
	wantAll22(t, "openWizard", open,
		"wizardValidatedPayload = null;",
		"setWizardCredentialInputsDisabled(false);",
		`document.getElementById("wizard-save-btn").disabled = true;`,
		// Prefill re-checks the generation after parsing, not
		// only before it.
		"if (seq !== wizardSeq) return; // closed/reopened during the parse",
	)

	validate := jsFunctionSlice(t, js, "async function validateWizardCredentials() {")
	wantAll22(t, "validateWizardCredentials", validate,
		"const payload = wizardCredentialPayload();",
		"const seq = wizardSeq;",
		// Inputs lock for the whole validation and any earlier
		// snapshot is unbound until this one succeeds.
		"wizardValidatedPayload = null;",
		"setWizardCredentialInputsDisabled(true);",
		"if (seq !== wizardSeq) return;",
		"if (seq !== wizardSeq) return; // closed/reopened during the parse",
		// Success snapshots exactly what was validated.
		"wizardValidatedPayload = data.valid ? { ...payload } : null;",
		"saveBtn.disabled = !data.valid;",
		// Catch/finally only touch this generation's controls.
		"if (seq !== wizardSeq && !sessionExpired) return;",
		"const ownsOperation = releaseWizardOperation(operationToken);",
		"if (ownsOperation || sessionExpired) {",
		"setWizardCredentialInputsDisabled(false);",
	)
	if strings.Count(validate, "if (seq !== wizardSeq) return;") != 2 {
		t.Error("validateWizardCredentials does not re-check wizardSeq after both awaits")
	}

	save := jsFunctionSlice(t, js, "async function saveWizardCredentials() {")
	wantAll22(t, "saveWizardCredentials", save,
		"const payload = wizardCredentialPayload();",
		// The snapshot compare happens before any request, and a
		// mismatch sends the admin back to revalidate.
		"if (!wizardPayloadMatches(payload, wizardValidatedPayload)) {",
		"btn.disabled = true;",
		"goWizardStep(2);",
		"setWizardCredentialInputsDisabled(true);",
		"if (seq !== wizardSeq) return;",
		"if (seq !== wizardSeq) return; // closed/reopened during the parse",
		// A successful save consumes the snapshot.
		"wizardValidatedPayload = null;",
		// Catch toasts and finally restores controls only for
		// this generation; Save re-enables only while the
		// snapshot still matches the inputs.
		"const ownsOperation = releaseWizardOperation(operationToken);",
		"if (ownsOperation || sessionExpired) {",
		"btn.disabled = !wizardPayloadMatches(wizardCredentialPayload(), wizardValidatedPayload);",
		"setWizardCredentialInputsDisabled(false);",
	)
	compare := strings.Index(save, "if (!wizardPayloadMatches(payload, wizardValidatedPayload)) {")
	fetch := strings.Index(save, "fetchWithStepUp(")
	if compare == -1 || fetch == -1 || compare > fetch {
		t.Error("saveWizardCredentials does not compare the snapshot before saving")
	}
	// No unguarded finally re-enabling Save on a reopened wizard.
	if strings.Contains(save, "btn.disabled = false;") {
		t.Error("saveWizardCredentials re-enables Save unconditionally in finally")
	}
}

// Round 22 (frontend, Low) #3: removeStorageAccount,
// openSettingsModal and deleteItem had no auth-epoch guard, so a
// completion landing after sign-out/expiry (and possibly a new
// sign-in) could run under, toast into, reload, or — via a stale
// 401 handled before any sequence check — clear the newer
// session. Each now captures the epoch up front and re-checks it
// after every await (confirm included, and delete's Undo), with
// the expiry the action itself detected still reporting via
// sessionExpired, mirroring rename/move/download.
func TestEpochGuardsStaleCompletionsFrontendWiring(t *testing.T) {
	js := readAppJS(t)

	remove := jsFunctionSlice(t, js, "async function removeStorageAccount(email, button) {")
	wantAll22(t, "removeStorageAccount", remove,
		"const epoch = authEpoch;",
		"if (!ok || !authEpochCurrent(epoch)) return;",
		"if (!authEpochCurrent(epoch)) return;",
		"if (authEpochCurrent(epoch) || sessionExpired) {",
		`toast(err.message || "Failed to remove account.", "error");`,
		"loadStoragePoolQuota(true);",
	)
	// The epoch is captured before the confirm and checked
	// before the 401 may clear the session.
	if strings.Index(remove, "const epoch = authEpoch;") > strings.Index(remove, "showConfirmDialog(") {
		t.Error("removeStorageAccount captures the epoch after the confirm")
	}
	if strings.Index(remove, "if (!authEpochCurrent(epoch)) return;") >
		strings.Index(remove, "clearExpiredSession();") {
		t.Error("removeStorageAccount can clear a newer session on a stale 401")
	}

	open := jsFunctionSlice(t, js, `async function openSettingsModal(initialFocusId = "setting-root-folder") {`)
	wantAll22(t, "openSettingsModal", open,
		"const epoch = authEpoch;",
		"const seq = ++settingsSeq;",
		"const loadCurrent = () => seq === settingsSeq && authEpochCurrent(epoch);",
		"let sessionExpired = false;",
		"if (loadCurrent() || sessionExpired) {",
		`toast(err.message || "Failed to load settings.", "error");`,
	)
	// loadCurrent gates both the 401 handling and the populate,
	// so a stale load neither clears a newer session nor fills
	// its form.
	if strings.Count(open, "if (!loadCurrent()) return;") != 2 {
		t.Error("openSettingsModal does not check loadCurrent() after both awaits")
	}
	if strings.Index(open, "if (!loadCurrent()) return;") >
		strings.Index(open, "clearExpiredSession();") {
		t.Error("openSettingsModal can clear a newer session on a stale 401")
	}

	del := jsFunctionSlice(t, js, "async function deleteItem(fileId, filename) {")
	wantAll22(t, "deleteItem", del,
		"const epoch = authEpoch;",
		"if (!ok || !authEpochCurrent(epoch)) return;",
		"let sessionExpired = false;",
		"if (authEpochCurrent(epoch) || sessionExpired) {",
		"showSuccessModal(err.message, true);",
		"loadDirectory(navigationFolderId());",
	)
	if strings.Index(del, "const epoch = authEpoch;") > strings.Index(del, "showConfirmDialog(") {
		t.Error("deleteItem captures the epoch after the confirm")
	}
	if strings.Index(del, "if (!authEpochCurrent(epoch)) return;") >
		strings.Index(del, "clearExpiredSession();") {
		t.Error("deleteItem can clear a newer session on a stale 401")
	}
	// The Undo closure is epoch-guarded on both sides of its
	// restore request: before sending and before toasting/
	// reloading (in addition to the delete's own check).
	if n := strings.Count(del, "if (!authEpochCurrent(epoch)) return;"); n != 4 {
		t.Errorf("deleteItem has %d epoch checks, want 4 (delete, error parse, undo before, undo after)", n)
	}
	undo := strings.Index(del, `"/restore"`)
	if undo == -1 ||
		!strings.Contains(del[:undo], "if (!authEpochCurrent(epoch)) return;") ||
		!strings.Contains(del[undo:], "if (!authEpochCurrent(epoch)) return;") {
		t.Error("deleteItem Undo is not epoch-guarded around the restore request")
	}
}
