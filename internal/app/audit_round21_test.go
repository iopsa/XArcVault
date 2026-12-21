package app

import (
	"strings"
	"testing"
)

func wantAll21(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s missing %q", where, want)
		}
	}
}

// Round 21 (frontend, Low) #1: handleCreateFolder read
// currentFolderId on every busy/429 retry attempt and again for
// the cache seed, so closing the modal and navigating (or a
// history pop) during the retry wait silently retargeted the
// creation — and its seeded cache entry — to the folder navigated
// to. The parent is now captured at submit and used by every
// attempt and the seed/invalidate; only the post-create reload
// re-reads where the admin is (navigationFolderId since round
// 22, so a pending navigation is neither undone nor superseded).
// No JS test harness, so pin the wiring like the round 16-20
// tests.
func TestCreateFolderCapturesParentFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	create := jsFunctionSlice(t, js, "async function handleCreateFolder(event) {")
	wantAll21(t, "handleCreateFolder", create,
		"const parentId = navigationFolderId();",
		`if (parentId) formData.append("parent_id", parentId);`,
		"seedFolderCache(parentId, name, created.folder.id);",
		"invalidateFolderCacheKey(parentId, name);",
		"loadDirectory(navigationFolderId());",
	)
	// navigationFolderId is read exactly three times: the
	// submit-time capture, the success reload of wherever
	// the admin is now, and (round 40) the timeout
	// uncertain reload. Any further read is a retry/seed
	// retargeting the creation, and currentFolderId is
	// never read directly (round 22: it lags a pending
	// navigation).
	if n := strings.Count(create, "navigationFolderId()"); n != 3 {
		t.Errorf("handleCreateFolder reads navigationFolderId() %d times, want 3 (capture + reload + timeout reload)", n)
	}
	if strings.Contains(create, "= currentFolderId") || strings.Contains(create, "(currentFolderId)") {
		t.Error("handleCreateFolder reads currentFolderId directly, want navigationFolderId()")
	}
	// The capture precedes the retry loop's first request.
	capture := strings.Index(create, "const parentId = navigationFolderId();")
	fetch := strings.Index(create, `apiFetch(API_URL + "/api/folder"`)
	if capture == -1 || fetch == -1 || capture > fetch {
		t.Error("handleCreateFolder does not capture the parent before the first create request")
	}
}

// Round 21 (frontend, Low) #2: the folder/rename/move modals stay
// closable while their request runs and can be reopened — for a
// different item, or a new folder name — before it completes. The
// stale completion then closed/reset the reopened modal (wiping
// its input) and re-enabled its submit button, including one a
// newer submit had disabled. Each show* now bumps a modal
// generation sequence the submit captures with the item identity;
// a completion may close/reset the modal or re-enable the button
// only while the generation (and auth epoch) is unchanged.
// Closing without reopening does not bump, so that completion
// still toasts and reloads.
func TestModalCompletionGenerationGuardFrontendWiring(t *testing.T) {
	js := readAppJS(t)
	wantAll21(t, "app.js", js,
		"let folderModalSeq = 0;",
		"let renameModalSeq = 0;",
		"let moveModalSeq = 0;",
	)

	modals := []struct {
		name      string
		show      string
		close     string
		handler   string
		seq       string
		closeCall string
		captures  []string
		identity  []string // globals read only by their capture line
	}{
		{
			name:      "folder",
			show:      "function showCreateFolderPrompt() {",
			close:     "function closeFolderModal() {",
			handler:   "async function handleCreateFolder(event) {",
			seq:       "folderModalSeq",
			closeCall: "closeFolderModal();",
			captures: []string{
				"const parentId = navigationFolderId();",
				"const seq = folderModalSeq;",
			},
		},
		{
			name:      "rename",
			show:      "function showRenameModal(file) {",
			close:     "function closeRenameModal() {",
			handler:   "async function handleRenameSubmit(event) {",
			seq:       "renameModalSeq",
			closeCall: "closeRenameModal();",
			captures: []string{
				"const targetId = renameTargetId;",
				"const seq = renameModalSeq;",
				`API_URL + "/api/files/" + encodeURIComponent(String(targetId)), {`,
				"invalidateFolderCacheForId(targetId);",
			},
			identity: []string{"renameTargetId"},
		},
		{
			name:      "move",
			show:      "function showMoveModal(file) {",
			close:     "function closeMoveModal() {",
			handler:   "async function handleMoveHere() {",
			seq:       "moveModalSeq",
			closeCall: "closeMoveModal();",
			captures: []string{
				"const targetId = moveTargetId;",
				"const targetName = moveTargetName;",
				"const destinationId = moveFolderId;",
				"const seq = moveModalSeq;",
				`API_URL + "/api/files/" + encodeURIComponent(String(targetId)), {`,
				"body: JSON.stringify({ parent_id: destinationId })",
				"invalidateFolderCacheForId(targetId);",
				"invalidateFolderCacheKey(destinationId, targetName);",
			},
			identity: []string{"moveTargetId", "moveTargetName"},
		},
	}

	for _, m := range modals {
		// Opening (including reopening for another item) starts a
		// new generation; closing alone does not, so a completion
		// landing on a merely-closed modal still toasts/reloads.
		show := jsFunctionSlice(t, js, m.show)
		wantAll21(t, m.name+" show", show, m.seq+"++;")
		closeFn := jsFunctionSlice(t, js, m.close)
		if strings.Contains(closeFn, m.seq) {
			t.Errorf("%s close bumps %s: a merely-closed modal's completion would be dropped", m.name, m.seq)
		}

		handler := jsFunctionSlice(t, js, m.handler)
		wantAll21(t, m.name+" handler", handler, m.captures...)
		wantAll21(t, m.name+" handler", handler,
			"const epoch = authEpoch;",
			"const modalCurrent = () => seq === "+m.seq+" && epoch === authEpoch;",
			// Success closes the modal only if it is still this
			// submit's generation, and toasts/reloads only in the
			// session that submitted.
			"if (modalCurrent()) "+m.closeCall,
			"if (authEpochCurrent(epoch)) {",
		)
		// The error path re-enables the button only for its own
		// generation, never a newer submit's. Round 8: move's
		// error path is a single guarded statement; its finally
		// re-syncs the picker buttons under the submit owner.
		if m.name == "move" {
			wantAll21(t, m.name+" handler", handler,
				`if (btn && modalCurrent()) btn.textContent = "Move here";`,
				"if (moveSubmittingOwner === seq) {")
		} else {
			wantAll21(t, m.name+" handler", handler, "if (btn && modalCurrent()) {")
		}
		// Round 7: the move button's enabled state is owned by
		// syncMovePickerButtons (pending/failed picker guard), so
		// its error path re-syncs instead of force-enabling.
		if m.name == "move" {
			wantAll21(t, m.name+" handler", handler, "syncMovePickerButtons();")
		} else {
			wantAll21(t, m.name+" handler", handler, "btn.disabled = false;")
		}
		// No unguarded close: every close call is generation-
		// guarded (round 34: success and timeout-ambiguous paths
		// both close, both guarded).
		if strings.Count(handler, m.closeCall) == 0 ||
			strings.Count(handler, m.closeCall) !=
				strings.Count(handler, "if (modalCurrent()) "+m.closeCall) {
			t.Errorf("%s handler closes its modal outside the generation guard", m.name)
		}
		// The item identity globals are read only by the capture
		// line; the request and cache invalidation use the
		// captured values even if the modal was reopened for a
		// different item meanwhile.
		for _, global := range m.identity {
			if n := strings.Count(handler, global); n != 1 {
				t.Errorf("%s handler reads %s %d times, want 1 (the submit-time capture)", m.name, global, n)
			}
		}
		// The generation is captured before the request is sent.
		capture := strings.Index(handler, "const seq = "+m.seq+";")
		fetch := strings.Index(handler, "apiFetch(")
		if capture == -1 || fetch == -1 || capture > fetch {
			t.Errorf("%s handler does not capture its generation before the request", m.name)
		}
	}

	// Move's destination global is also read by the pre-submit
	// "choose a destination" check, so it appears twice: that
	// check and the capture. The request/invalidation above use
	// the captured destinationId.
	move := jsFunctionSlice(t, js, "async function handleMoveHere() {")
	if n := strings.Count(move, "moveFolderId"); n != 2 {
		t.Errorf("handleMoveHere reads moveFolderId %d times, want 2 (destination check + capture)", n)
	}

	// Folder retry progress text must not overwrite a reopened
	// modal's button either.
	create := jsFunctionSlice(t, js, "async function handleCreateFolder(event) {")
	wantAll21(t, "handleCreateFolder", create,
		`if (btn && modalCurrent()) btn.textContent = "Waiting...";`,
		`if (btn && modalCurrent()) btn.textContent = "Creating...";`,
	)
	if strings.Contains(create, "if (btn) btn.textContent") {
		t.Error("handleCreateFolder updates the button text outside the generation guard")
	}

	// A stale rename/move 401 must not clear a newer session, but
	// the expiry this submit itself cleared still toasts.
	for _, handler := range []string{
		"async function handleRenameSubmit(event) {",
		"async function handleMoveHere() {",
	} {
		body := jsFunctionSlice(t, js, handler)
		wantAll21(t, handler, body,
			"if (epoch === authEpoch) {",
			"sessionExpired = true;",
			"clearExpiredSession();",
			"if (authEpochCurrent(epoch) || sessionExpired) {",
		)
	}
}
