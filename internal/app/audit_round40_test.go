package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 40 frontend lows. No JS test harness, so pin the
// wiring like the earlier frontend rounds.
func TestRound40FrontendLows(t *testing.T) {
	js := readAppJS(t)

	// L1: signed-in render-auth fallback schedules an
	// immediate re-derive instead of waiting for the 30s
	// health poll.
	auth := jsFunctionSlice(t, js, "function checkAuthStatus() {")
	for _, want := range []string{
		"if (authed) {",
		"setTimeout(() => {",
		"syncDeletingIndicator();",
		"updateRamPill();",
	} {
		if !strings.Contains(auth, want) {
			t.Errorf("checkAuthStatus fallback missing %q", want)
		}
	}

	// L2: a clear-audit retry that succeeds dismisses the
	// earlier timeout's persistent uncertain toast.
	clear := jsFunctionSlice(t, js, "async function clearAuditLog() {")
	if !strings.Contains(clear, `dismissToastById("clear-audit-uncertain-toast");`) {
		t.Error("clearAuditLog success does not dismiss the uncertain toast")
	}

	// L3: drop progress label matches file-only drops.
	if !strings.Contains(js, `"Reading dropped files\u2026 ("`) {
		t.Error("drop progress label has no file-only variant")
	}

	// L4: create-folder timeout is uncertain + reload,
	// like rename/move.
	create := jsFunctionSlice(t, js, "async function handleCreateFolder(event) {")
	for _, want := range []string{
		"isTimeoutError(err)",
		"invalidateFolderCacheKey(parentId, name);",
		"closeFolderModal();",
		"loadDirectory(navigationFolderId());",
		"uncertain: it may already exist.",
	} {
		if !strings.Contains(create, want) {
			t.Errorf("handleCreateFolder timeout path missing %q", want)
		}
	}

	// app.js cache version bumped with the static change.
	raw, err := os.ReadFile(filepath.Join("..", "..", "static", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "app.js?v=57") ||
		strings.Contains(string(raw), "app.js?v=56") {
		t.Error("index.html app.js version not bumped to v57")
	}

	// Security low: repo unit values/comments agree with
	// production (512M / 150%, no stale tunnel claim).
	unit, err := os.ReadFile(filepath.Join("..", "..", "deploy", "xarcvault.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MemoryMax=512M", "CPUQuota=150%"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("deploy unit missing %q", want)
		}
	}
	for _, stale := range []string{"MemoryMax=256M", "CPUQuota=50%",
		"loopback only, behind nginx/tunnel"} {
		if strings.Contains(string(unit), stale) {
			t.Errorf("deploy unit still carries stale %q", stale)
		}
	}
}
