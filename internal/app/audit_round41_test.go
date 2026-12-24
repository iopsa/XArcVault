package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 41 frontend lows L1-L8. No JS harness; pin
// wiring like earlier frontend rounds.
func TestRound41FrontendLows(t *testing.T) {
	js := readAppJS(t)
	read := func(name string) string {
		raw, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	index := read("static/index.html")
	css := read("static/style.css")
	themeInit := read("static/theme-init.js")
	readme := read("README.md")

	for _, want := range []string{
		"function apiNetworkError()",
		"err instanceof TypeError && !callerSignal?.aborted",
		"function isUncertainError(err)",
		"The connection was lost while ",
		"uncertainLead(err,",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing L1 %q", want)
		}
	}
	if strings.Contains(js, "if (isTimeoutError(err)") {
		t.Error("a mutation site still keys on timeout alone (L1)")
	}

	readJson := jsFunctionSlice(t, js, "async function readJsonOrEmpty(res) {")
	if !strings.Contains(readJson, "err instanceof TypeError") ||
		!strings.Contains(readJson, "throw apiNetworkError()") {
		t.Error("readJsonOrEmpty does not forward body TypeError (L2)")
	}
	totp := jsFunctionSlice(t, js, "async function handleTOTPSetup() {")
	for _, want := range []string{
		`typeof data.secret !== "string"`,
		`data.otpauth_uri.startsWith("otpauth://")`,
		"throw apiNetworkError()",
	} {
		if !strings.Contains(totp, want) {
			t.Errorf("handleTOTPSetup missing L2 %q", want)
		}
	}

	auth := jsFunctionSlice(t, js, "function checkAuthStatus() {")
	for _, want := range []string{
		"authEpochCurrent(epoch)",
		"renderPoolSummary(lastPoolSummaryRows)",
		"updateRamPill(true);",
		`document.getElementById("boot-login-hint")?.remove();`,
	} {
		if !strings.Contains(auth, want) {
			t.Errorf("checkAuthStatus fallback missing L3 %q", want)
		}
	}

	create := jsFunctionSlice(t, js, "async function handleCreateFolder(event) {")
	for _, want := range []string{
		`created in " + parentName`,
		"navigationFolderId() === parentId",
		"loadDirectory(parentId);",
	} {
		if !strings.Contains(create, want) {
			t.Errorf("handleCreateFolder missing L4 %q", want)
		}
	}

	for _, want := range []string{
		"uncertain: true",
		"uncertain: stalled || bodySent",
		"archiveUploadUncertain",
		"uncertainBeforeCancel > 0",
		"may already be stored",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing L5 %q", want)
		}
	}

	if strings.Contains(css, "min-width:320px") {
		t.Error("style.css still forces min-width:320px (L6)")
	}
	if !strings.Contains(index, `id="file-input-label" aria-live="polite"`) {
		t.Error("drop label has no aria-live (L6)")
	}
	if !strings.Contains(js, "function removeToastEl(el)") ||
		!strings.Contains(js, "target.focus({ preventScroll: true })") {
		t.Error("toast removal does not transfer focus (L6)")
	}

	if strings.Count(readme, "| :---: | :---: |") != 1 {
		t.Error("README screenshots are not one 2x2 table (L7)")
	}

	for _, want := range []string{
		"__drivestashBootThemeWired",
		"__drivestashBootLoginWired",
		"__drivestashAppLoginWired",
		"MutationObserver",
		"boot-login-hint",
	} {
		if !strings.Contains(themeInit, want) {
			t.Errorf("theme-init.js missing L8 %q", want)
		}
	}
	if !strings.Contains(js, "if (!window.__drivestashBootThemeWired)") {
		t.Error("app.js does not guard boot-wired theme toggle (L8)")
	}
	if strings.Contains(index, `rel="preload" href="/fonts/ubuntu-400.woff2`) {
		t.Error("index.html preloads Ubuntu 400 for the anonymous login page")
	}
	if !strings.Contains(themeInit, "/fonts/ubuntu-400.woff2?v=1") {
		t.Error("theme-init.js does not preload Ubuntu 400 for boot-authed loads")
	}

	for _, want := range []string{
		"app.js?v=60", "style.css?v=48", "theme-init.js?v=24",
	} {
		if !strings.Contains(index, want) {
			t.Errorf("index.html missing %q", want)
		}
	}

	unit := read("deploy/drivestash.service")
	if !strings.Contains(unit, "LimitNOFILE=8192") {
		t.Error("deploy unit LimitNOFILE not 8192")
	}
	ignore := read(".dockerignore")
	for _, want := range []string{
		"service_account*.json", "*.key", "*.pem", "*.crt", "*.p12",
	} {
		if !strings.Contains(ignore, want) {
			t.Errorf(".dockerignore missing %q", want)
		}
	}
}
