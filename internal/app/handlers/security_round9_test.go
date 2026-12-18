package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Round 9 M5: a deferred proof that aged out queueing for locks,
// or whose request was cancelled, refuses before TOTP consumption.
func TestStepUpProofFreshnessRound9(t *testing.T) {
	cfg := testConfig(t)
	snap := cfg.AuthSnapshot()
	stale := stepUpProof{
		verifiedAt:   time.Now().Add(-stepUpProofMaxAge - time.Minute),
		passwordHash: snap.AdminPasswordHash,
		mode:         stepUpBoth,
	}
	req := httptest.NewRequest("POST", "/x", nil)
	rec := httptest.NewRecorder()
	if stale.checkGenerationLocked(cfg, rec, req) {
		t.Fatal("stale proof accepted")
	}
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step_up_expired") {
		t.Fatalf("stale proof: %d %s", rec.Code, rec.Body.String())
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fresh := stepUpProof{
		verifiedAt:   time.Now(),
		passwordHash: snap.AdminPasswordHash,
		mode:         stepUpBoth,
	}
	req = httptest.NewRequest("POST", "/x", nil).WithContext(ctx)
	rec = httptest.NewRecorder()
	if fresh.checkGenerationLocked(cfg, rec, req) {
		t.Fatal("cancelled proof accepted")
	}
	if rec.Code != http.StatusRequestTimeout {
		t.Fatalf("cancelled proof: %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest("POST", "/x", nil)
	rec = httptest.NewRecorder()
	if !fresh.checkGenerationLocked(cfg, rec, req) {
		t.Fatalf("fresh proof refused: %d %s", rec.Code, rec.Body.String())
	}
}

// Round 9 M6: padded tokens hash/match trimmed in the denylist.
func TestRevokedDenylistTrimRound9(t *testing.T) {
	rememberRevokedGrantTokens("  refresh-abc\ufeff ", "\taccess-xyz\n")
	if !grantTokenRecentlyRevoked("refresh-abc", "") {
		t.Fatal("clean refresh token not matched against padded capture")
	}
	if !grantTokenRecentlyRevoked("", " access-xyz ") {
		t.Fatal("padded access token not matched")
	}
	if grantTokenRecentlyRevoked("refresh-other", "") {
		t.Fatal("unrelated token matched")
	}
	if trimGrantToken(" \ufeff ") != "" {
		t.Fatal("whitespace/FEFF-only token not empty after trim")
	}
}

// Round 9 M7: parallelism counts toward argon slot weight.
func TestArgonWeightParallelismRound9(t *testing.T) {
	if argon2SlotWeight(3, 64<<10, 16) != 2 {
		t.Fatal("t=3/m=64MiB/p=16 must claim both slots")
	}
	if argon2SlotWeight(1, 8<<10, 16) != 1 {
		t.Fatal("t=1/m=8MiB/p=16 stays weight 1")
	}
	if argon2SlotWeight(3, 64<<10, 4) != 1 {
		t.Fatal("fresh export stays weight 1")
	}
}
