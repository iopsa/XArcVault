package handlers

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"drivestash/internal/app/config"
)

func TestAuditRotation(t *testing.T) {
	cfg := testConfig(t)
	old := auditMaxBytes
	auditMaxBytes = 300
	defer func() { auditMaxBytes = old }()

	for i := 0; i < 20; i++ {
		auditLog(cfg, "test_event", strings.Repeat("x", 40))
	}

	current := auditPath(cfg)
	rotated := current + ".1"
	curInfo, err := os.Stat(current)
	if err != nil {
		t.Fatalf("audit.log missing: %v", err)
	}
	if curInfo.Size() > auditMaxBytes {
		t.Errorf("audit.log is %d bytes, cap is %d", curInfo.Size(), auditMaxBytes)
	}
	if _, err := os.Stat(rotated); err != nil {
		t.Fatalf("rotated audit.log.1 missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfg.CredentialsDir(), "audit.log.2")); !os.IsNotExist(err) {
		t.Error("more than one rotated generation kept")
	}

	// AuditTrail still returns entries across the rotation boundary.
	entries := readAuditEntries(t, cfg)
	if len(entries) == 0 {
		t.Fatal("no audit entries returned after rotation")
	}
	for _, e := range entries {
		if e.Event != "test_event" {
			t.Errorf("unexpected event %q", e.Event)
		}
	}
}

func readAuditEntries(t *testing.T, cfg *config.Config) []auditEntry {
	t.Helper()
	rec := httptest.NewRecorder()
	AuditTrail(cfg).ServeHTTP(rec, httptest.NewRequest("GET", "/api/admin/audit", nil))
	var body struct {
		Entries []auditEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode audit trail: %v", err)
	}
	return body.Entries
}
