package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
	"drivestash/internal/app/drive"
	"drivestash/internal/app/middleware"
)

// M3: clear-log is confirm-only, so the session is the whole
// authorization — a session revoked (or a must-change gate
// flipped on) while the request queued for LockWrites must
// refuse under the lock, leaving the trail intact.
func TestClearAuditTrailRevokedSessionRefused(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	auditLog(cfg, "login", "admin")

	stale, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion()+1)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("DELETE", "/api/admin/audit", nil)
	req.Header.Set("Authorization", "Bearer "+stale)
	rec := httptest.NewRecorder()
	ClearAuditTrail(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("clear with revoked session: got %d (%s), want 401", rec.Code, rec.Body.String())
	}
	raw, err := os.ReadFile(auditPath(cfg))
	if err != nil || !strings.Contains(string(raw), `"event":"login"`) {
		t.Fatalf("trail erased by revoked session: err=%v raw=%s", err, raw)
	}

	// Must-change flip under the lock likewise refuses.
	if err := cfg.MarkMustChangePassword(); err != nil {
		t.Fatal(err)
	}
	valid, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("DELETE", "/api/admin/audit", nil)
	req.Header.Set("Authorization", "Bearer "+valid)
	rec = httptest.NewRecorder()
	ClearAuditTrail(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("clear under must-change: got %d (%s), want 403", rec.Code, rec.Body.String())
	}
	raw, err = os.ReadFile(auditPath(cfg))
	if err != nil || !strings.Contains(string(raw), `"event":"login"`) {
		t.Fatalf("trail erased under must-change: err=%v raw=%s", err, raw)
	}
}

// auditLogEntry surfaces write failures (the clear handler
// turns a failed audit_cleared record into a 500 instead of
// claiming a recorded clear), and a pending repair newline
// keeps the next entry on its own parseable line after a
// partial write.
func TestAuditLogEntryErrorAndPartialLineRepair(t *testing.T) {
	cfg := testConfig(t)
	if err := os.MkdirAll(cfg.CredentialsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	// /dev/full: every write fails ENOSPC.
	if err := os.Symlink("/dev/full", auditPath(cfg)); err != nil {
		t.Skipf("symlink /dev/full: %v", err)
	}
	if err := auditLogEntry(cfg, "login", "admin", ""); err == nil {
		t.Fatal("auditLogEntry to /dev/full reported success")
	}
	if err := os.Remove(auditPath(cfg)); err != nil {
		t.Fatal(err)
	}

	// Simulate a partial entry (unterminated) plus the repair
	// flag a failed newline append would have left.
	partial := `{"time":"2026-12-19T00:00:00Z","event":"login","detai`
	if err := os.WriteFile(auditPath(cfg), []byte(partial), 0o600); err != nil {
		t.Fatal(err)
	}
	auditMu.Lock()
	auditDirEnsured = cfg.CredentialsDir()
	resetAuditCacheLocked()
	auditNeedsNewline = true
	auditMu.Unlock()
	t.Cleanup(func() {
		auditMu.Lock()
		auditNeedsNewline = false
		auditMu.Unlock()
	})
	if err := auditLogEntry(cfg, "settings_updated", "admin", ""); err != nil {
		t.Fatalf("auditLogEntry after partial: %v", err)
	}
	raw, err := os.ReadFile(auditPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 || lines[0] != partial {
		t.Fatalf("partial line not terminated cleanly: %q", raw)
	}
	var e auditEntry
	if err := json.Unmarshal([]byte(lines[1]), &e); err != nil || e.Event != "settings_updated" {
		t.Fatalf("entry after partial not parseable: %q err=%v", lines[1], err)
	}
	auditMu.Lock()
	needs := auditNeedsNewline
	auditMu.Unlock()
	if needs {
		t.Fatal("repair flag still set after successful write")
	}
}

// Rotation is deferred while a journal is pending, but only up
// to the hard cap: past 2x the generation rotates into .1
// instead of growing without bound.
func TestAuditRotationBoundedDuringJournalPending(t *testing.T) {
	cfg := testConfig(t)
	old := auditMaxBytes
	auditMaxBytes = 300
	t.Cleanup(func() { auditMaxBytes = old })
	cfg.MarkJournalPending()

	// Past the normal cap, below the hard cap: no rotation yet,
	// the interrupted state's trail stays in one file.
	for i := 0; i < 3; i++ {
		auditLog(cfg, "test_event", strings.Repeat("x", 100))
	}
	info, err := os.Stat(auditPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() <= auditMaxBytes {
		t.Fatalf("setup: audit.log %d bytes, want past normal cap %d", info.Size(), auditMaxBytes)
	}
	if _, err := os.Stat(auditPath(cfg) + ".1"); !os.IsNotExist(err) {
		t.Fatalf("rotated below journal hard cap: %v", err)
	}

	// Keep writing: rotation must eventually happen and the
	// live file must stay bounded by the hard cap.
	for i := 0; i < 20; i++ {
		auditLog(cfg, "test_event", strings.Repeat("x", 100))
	}
	if _, err := os.Stat(auditPath(cfg) + ".1"); err != nil {
		t.Fatalf("no rotation past journal hard cap: %v", err)
	}
	info, err = os.Stat(auditPath(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if hard := auditMaxBytes * auditJournalHardCapFactor; info.Size() > hard {
		t.Fatalf("audit.log %d bytes exceeds journal hard cap %d", info.Size(), hard)
	}
}

// Absent optional settings fields preserve stored values (JSON
// null included); explicit empty keeps its clearing semantics
// for clearable fields and stays a 400 for root/cap.
func TestSettingsAbsentFieldsPreserve(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	pool := drive.NewPool(cfg)
	s := cfg.SettingsSnapshot()
	s.PrimaryDownloadAccount = "primary@example.com"
	s.AccountStorageCapBytes = 5 << 30
	s.AdminDomainOnly = true
	s.ClientID = "client.apps.googleusercontent.com"
	s.ClientSecret = "stored-secret"
	s.RedirectURI = "https://example.com/cb"
	s.BackendURL = "https://api.example.com"
	s.AuthURL = "https://auth.example.com"
	if err := cfg.ApplySettings(s); err != nil {
		t.Fatal(err)
	}
	rootBefore := cfg.RootFolderID()

	// Cap-only save mentioning nothing else (nulls preserve too).
	body := `{"settings_version":"` + cfg.SettingsVersion() +
		`","account_storage_cap_gib":"2","client_id":null,"backend_url":null}`
	if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("cap-only save: got %d (%s)", rec.Code, rec.Body.String())
	}
	got := cfg.SettingsSnapshot()
	if got.RootFolderID != rootBefore || got.PrimaryDownloadAccount != "primary@example.com" ||
		got.AccountStorageCapBytes != 2<<30 || !got.AdminDomainOnly ||
		got.ClientID != "client.apps.googleusercontent.com" || got.ClientSecret != "stored-secret" ||
		got.RedirectURI != "https://example.com/cb" || got.BackendURL != "https://api.example.com" ||
		got.AuthURL != "https://auth.example.com" {
		t.Fatalf("absent fields wiped: %+v", got)
	}

	// Version-only save: no change, no step-up demanded.
	body = `{"settings_version":"` + cfg.SettingsVersion() + `"}`
	if rec := postSettings(cfg, pool, body, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("version-only save: got %d (%s)", rec.Code, rec.Body.String())
	}
	if got := cfg.SettingsSnapshot(); got.ClientID == "" || got.BackendURL == "" {
		t.Fatalf("version-only save wiped fields: %+v", got)
	}

	// Explicit empty clears the clearable fields, preserves
	// the unmentioned root/cap/domain-only/secret.
	body = `{"settings_version":"` + cfg.SettingsVersion() +
		`","primary_download_account":"","client_id":"","redirect_uri":"","backend_url":"","auth_url":""}`
	if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusOK {
		t.Fatalf("explicit-clear save: got %d (%s)", rec.Code, rec.Body.String())
	}
	got = cfg.SettingsSnapshot()
	if got.PrimaryDownloadAccount != "" || got.ClientID != "" || got.RedirectURI != "" ||
		got.BackendURL != "" || got.AuthURL != "" {
		t.Fatalf("explicit empty did not clear: %+v", got)
	}
	if got.RootFolderID != rootBefore || got.AccountStorageCapBytes != 2<<30 ||
		!got.AdminDomainOnly || got.ClientSecret != "stored-secret" {
		t.Fatalf("explicit-clear save wiped unmentioned fields: %+v", got)
	}

	// Explicit empty root/cap remain 400s.
	for _, field := range []string{`"root_folder_id":""`, `"account_storage_cap_gib":""`} {
		body = `{"settings_version":"` + cfg.SettingsVersion() + `",` + field + `}`
		if rec := postSettings(cfg, pool, body, testAdminPassword, ""); rec.Code != http.StatusBadRequest {
			t.Fatalf("explicit empty %s: got %d (%s), want 400", field, rec.Code, rec.Body.String())
		}
	}
}

func successIPExempt(ip string) bool {
	globalAuthBudget.mu.Lock()
	defer globalAuthBudget.mu.Unlock()
	_, ok := globalAuthBudget.successIPs[authBucketKey(ip)]
	return ok
}

// Success-IP exemption consistency: TOTP-only immediate success
// earns it, deferred success earns it only once confirmed
// (counter consumed), and a replayed deferred code earns none.
func TestStepUpSuccessIPExemptionConsistency(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	secret := enableTOTPForTest(t, cfg)
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	mkReq := func(ip string) *http.Request {
		req := httptest.NewRequest("POST", "/api/admin/settings", nil)
		req.RemoteAddr = ip + ":1234"
		return req
	}

	// Deferred both-factors: not exempt at verify, exempt
	// after confirmLocked consumes the counter.
	proof, ok := verifyStepUpDeferred(cfg, httptest.NewRecorder(), mkReq("203.0.113.10"),
		map[string]string{"step_up_password": testAdminPassword, "step_up_totp": code}, stepUpBoth)
	if !ok {
		t.Fatal("deferred proof refused")
	}
	if successIPExempt("203.0.113.10") {
		t.Fatal("deferred proof earned exemption before confirmation")
	}
	unlock := cfg.LockWrites()
	confirmed := proof.confirmLocked(cfg, httptest.NewRecorder(), mkReq("203.0.113.10"))
	unlock()
	if !confirmed {
		t.Fatal("deferred proof did not confirm")
	}
	if !successIPExempt("203.0.113.10") {
		t.Fatal("confirmed deferred proof earned no exemption")
	}

	// Replay of the consumed code from another IP: verifies,
	// refuses at consumption, earns no exemption.
	proof, ok = verifyStepUpDeferred(cfg, httptest.NewRecorder(), mkReq("203.0.113.11"),
		map[string]string{"step_up_password": testAdminPassword, "step_up_totp": code}, stepUpBoth)
	if !ok {
		t.Fatal("replay deferred proof refused at verify")
	}
	unlock = cfg.LockWrites()
	confirmed = proof.confirmLocked(cfg, httptest.NewRecorder(), mkReq("203.0.113.11"))
	unlock()
	if confirmed {
		t.Fatal("replayed code confirmed")
	}
	if successIPExempt("203.0.113.11") {
		t.Fatal("replayed code earned exemption")
	}
}

// TOTP-only immediate step-up success earns the exemption like
// a password success. (Separate config/code from the deferred
// test so the counter is fresh.)
func TestStepUpTOTPOnlySuccessIPExemption(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	secret := enableTOTPForTest(t, cfg)
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/admin/settings", nil)
	req.RemoteAddr = "203.0.113.12:1234"
	if !verifyStepUp(cfg, httptest.NewRecorder(), req,
		map[string]string{"step_up_totp": code}, true) {
		t.Fatal("TOTP-only step-up refused")
	}
	if !successIPExempt("203.0.113.12") {
		t.Fatal("TOTP-only success earned no exemption")
	}
}

// A correct TOTP code whose replay counter cannot persist is a
// 503 server fault — not a wrong code — and burns no failure
// budget, at login and at step-up alike.
func TestTOTPPersistFailure503NoBudgetBurn(t *testing.T) {
	resetAuthLimitersForTest()
	defer resetAuthLimitersForTest()
	cfg := strongTestConfig(t)
	secret := enableTOTPForTest(t, cfg)
	code, err := crypto.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Break config persistence: config path becomes a
	// non-empty directory, so the counter persist's rename
	// cannot land.
	path := cfg.ConfigPath()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	budgetHits := func() int {
		globalAuthBudget.mu.Lock()
		defer globalAuthBudget.mu.Unlock()
		return len(globalAuthBudget.hits)
	}

	req := httptest.NewRequest("POST", "/api/auth/login",
		strings.NewReader(`{"password":"`+testAdminPassword+`","totp_code":"`+code+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.13:1234"
	rec := httptest.NewRecorder()
	Login(cfg).ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), "totp_persist_failed") {
		t.Fatalf("login persist failure: got %d (%s), want 503 totp_persist_failed",
			rec.Code, rec.Body.String())
	}
	if n := budgetHits(); n != 0 {
		t.Fatalf("login persist failure burned budget: %d hits", n)
	}

	req = httptest.NewRequest("POST", "/api/admin/settings", nil)
	req.RemoteAddr = "203.0.113.13:1234"
	rec = httptest.NewRecorder()
	if verifyStepUp(cfg, rec, req, map[string]string{"step_up_totp": code}, true) {
		t.Fatal("step-up succeeded despite persist failure")
	}
	if rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), "totp_persist_failed") {
		t.Fatalf("step-up persist failure: got %d (%s), want 503 totp_persist_failed",
			rec.Code, rec.Body.String())
	}
	if n := budgetHits(); n != 0 {
		t.Fatalf("step-up persist failure burned budget: %d hits", n)
	}
}

// Empty Bearer falls back to the session cookie, mirroring
// middleware; a non-empty garbage Bearer still shadows it.
func TestAdminSessionTokenEmptyBearerFallback(t *testing.T) {
	cfg := strongTestConfig(t)
	token, err := crypto.SignAdmin(cfg.SecretKey(), time.Hour, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	mkReq := func(auth string) *http.Request {
		req := httptest.NewRequest("GET", "/api/auth/google/callback", nil)
		// Loopback host: the plain (non-__Host-) cookie name is
		// only accepted on non-secure requests.
		req.Host = "localhost"
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		req.AddCookie(&http.Cookie{
			Name:  middleware.SessionCookieNameFor(false),
			Value: token,
		})
		return req
	}
	if got, ok := adminSessionToken(cfg, mkReq("Bearer ")); !ok || got != token {
		t.Fatalf("empty Bearer + cookie: ok=%v got=%q", ok, got)
	}
	if got, ok := adminSessionToken(cfg, mkReq("")); !ok || got != token {
		t.Fatalf("cookie only: ok=%v got=%q", ok, got)
	}
	if got, ok := adminSessionToken(cfg, mkReq("Bearer garbage")); !ok || got != token {
		t.Fatalf("garbage Bearer must fall back to cookie: ok=%v got=%q", ok, got)
	}
	if got, ok := adminSessionToken(cfg, mkReq("bearer "+token)); !ok || got != token {
		t.Fatalf("lowercase bearer: ok=%v got=%q", ok, got)
	}
}

// The credential probe never follows redirects (the secret in
// the form body must not be resent to a redirect target) and
// honours its context deadline.
func TestProbeGoogleCredentialsNoRedirectAndContext(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	old := googleTokenURL
	defer func() { googleTokenURL = old }()
	googleTokenURL = redirector.URL
	ok, msg := probeGoogleCredentials(context.Background(),
		"id.apps.googleusercontent.com", "probe-secret", "https://example.com/cb")
	if ok {
		t.Fatalf("redirect probe reported success: %s", msg)
	}
	if n := targetHits.Load(); n != 0 {
		t.Fatalf("probe followed redirect %d times, resending the secret", n)
	}
	if strings.Contains(msg, "probe-secret") {
		t.Fatalf("probe message leaks secret: %s", msg)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slow.Close()
	googleTokenURL = slow.URL
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	ok, _ = probeGoogleCredentials(ctx,
		"id.apps.googleusercontent.com", "probe-secret", "https://example.com/cb")
	if ok {
		t.Fatal("timed-out probe reported success")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("probe ignored context deadline: %v", elapsed)
	}
}
