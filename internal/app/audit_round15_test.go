package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 15 (Medium, frontend half): handleBackupImport used to
// JSON.parse the chosen file and hand the parsed object to
// fetchWithStepUp, which re-stringified it with the step-up fields
// merged in. That collapsed duplicate keys (and file.text() had
// already repaired invalid UTF-8 bytes to U+FFFD) before the
// server's raw-key check (round 14) could see them, so importing
// through the panel silently dropped or renamed the very entries
// the check refuses for API clients. The panel now sends the
// file's raw bytes as the request body and carries step-up proof
// in headers (fetchWithStepUp with no jsonBody). No JS test
// harness, so pin the wiring like the round 7/8 frontend tests.
func TestBackupImportSendsRawFileFrontendWiring(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "static", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(raw)

	start := strings.Index(js, "async function handleBackupImport() {")
	if start == -1 {
		t.Fatal("app.js has no handleBackupImport")
	}
	fn := js[start:]

	// The raw File is the body, sent as JSON, with no jsonBody
	// argument for fetchWithStepUp to merge step-up fields into.
	for _, want := range []string{
		`const res = await fetchWithStepUp(AUTH_URL + "/api/admin/backup", {`,
		`method: "POST",`,
		`headers: { "Content-Type": "application/json" },`,
		"body: file",
		// RESTORE confirmation flow intact.
		"Type RESTORE to continue:",
		`if (typed !== "RESTORE") {`,
		`toast("Import canceled.", "info");`,
		// Server refusals are shown, not swallowed.
		`if (!res.ok) throw new Error(data.detail || "Failed to import backup.");`,
		`toast(err.message || "Failed to import backup.", "error");`,
	} {
		if !strings.Contains(fn, want) {
			t.Errorf("handleBackupImport missing %q", want)
		}
	}
	// Nothing in the import path may decode or re-encode the file:
	// each of these would defeat the server's raw-key check.
	for _, banned := range []string{
		"JSON.parse",
		"JSON.stringify",
		"file.text()",
		"file.arrayBuffer()",
		"parsed",
	} {
		if strings.Contains(fn, banned) {
			t.Errorf("handleBackupImport still contains %q; the backup must travel as raw bytes", banned)
		}
	}
	// Order: confirm RESTORE before any request, and surface the
	// error detail from the response that request produced.
	restore := strings.Index(fn, `if (typed !== "RESTORE")`)
	fetch := strings.Index(fn, "fetchWithStepUp")
	detail := strings.Index(fn, "data.detail")
	if restore == -1 || fetch == -1 || detail == -1 || !(restore < fetch && fetch < detail) {
		t.Error("handleBackupImport order is not RESTORE-confirm -> fetch -> error detail")
	}

	// With no jsonBody, fetchWithStepUp must put the proof in the
	// headers the server reads for raw-body import (password as
	// base64-of-UTF-8, TOTP as the code), never into the body.
	stepUpStart := strings.Index(js, "async function fetchWithStepUp(")
	if stepUpStart == -1 {
		t.Fatal("app.js has no fetchWithStepUp")
	}
	stepUpFn := js[stepUpStart:]
	if end := strings.Index(stepUpFn, "\nfunction "); end != -1 {
		stepUpFn = stepUpFn[:end]
	}
	for _, want := range []string{
		`opts.headers["X-Step-Up-Password-B64"]`,
		"encodeStepUpPasswordB64(stepUp.step_up_password)",
		`opts.headers["X-Step-Up-Totp"] = stepUp.step_up_totp;`,
	} {
		if !strings.Contains(stepUpFn, want) {
			t.Errorf("fetchWithStepUp missing header step-up %q", want)
		}
	}
}
