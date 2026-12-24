package drive

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/config"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// Round-5 H1: the journal gate must recheck AFTER LockTokens is
// acquired. A rotation queued behind an import (which holds
// LockTokens while latching journal-pending) previously passed
// the pre-lock check, waited, then wrote after the latch —
// recovery would roll the rotated token back to the dead one.
func TestJournalRecheckAfterTokenLock(t *testing.T) {
	p, tokensPath := ownPool(t)
	if err := p.MutateTokens(func(data map[string]TokenRecord) error {
		data["a@example.com"] = TokenRecord{RefreshToken: "refresh-1"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}

	unlock := p.cfg.LockTokens()
	done := make(chan error, 1)
	go func() {
		done <- p.MutateTokens(func(data map[string]TokenRecord) error {
			data["a@example.com"] = TokenRecord{RefreshToken: "refresh-rotated"}
			return nil
		})
	}()
	// Let the mutation queue on LockTokens, then latch pending
	// exactly as the import does while holding the lock.
	time.Sleep(50 * time.Millisecond)
	p.cfg.MarkJournalPending()
	unlock()

	select {
	case err := <-done:
		if !errors.Is(err, config.ErrJournalPending) {
			t.Fatalf("queued mutation err = %v, want ErrJournalPending", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("queued mutation never returned")
	}
	after, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("token store written after journal-pending latched")
	}
}

// Round-5: a trashed parent beside an uncertain (unreadable)
// parent is Uncertain (503), not Trashed (410) — membership may
// still hold via the uncertain chain.
func TestAncestryTrashedPlusUncertainIsUncertain(t *testing.T) {
	p := guardTestPool(t)
	nodes := map[string]map[string]interface{}{
		"abc":         {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
		"trashFolder": {"parents": []string{"abc"}, "trashed": true, "mimeType": FolderMimeType},
		"multi1":      {"parents": []string{"trashFolder", "missing1"}, "trashed": false, "mimeType": "text/plain"},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		node, ok := nodes[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"error": map[string]interface{}{"code": 404, "message": "not found"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(node)
	}))
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"),
		option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	v := p.CheckWithinArchiveRoot(context.Background(), svc, "multi1", p.CaptureHealthStamp("a@example.com"))
	if v.Allowed || v.Trashed || !v.Uncertain {
		t.Fatalf("multi-parent trashed+uncertain verdict = %+v, want uncertain only", v)
	}
}

// Round-5: a verdict computed while the ancestry generation
// moved (root change / ClearCaches mid-walk) must not be
// returned as Allowed under the new state.
func TestAncestryVerdictGenerationRecheck(t *testing.T) {
	p := guardTestPool(t)
	nodes := map[string]map[string]interface{}{
		"abc":     {"parents": []string{}, "trashed": false, "mimeType": FolderMimeType},
		"folder1": {"parents": []string{"abc"}, "trashed": false, "mimeType": FolderMimeType},
		"file1":   {"parents": []string{"folder1"}, "trashed": false, "mimeType": "text/plain"},
	}
	cleared := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		if id == "folder1" && !cleared {
			cleared = true
			p.ClearCaches() // generation moves mid-walk
		}
		node, ok := nodes[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(node)
	}))
	t.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"),
		option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	v := p.CheckWithinArchiveRoot(context.Background(), svc, "file1", p.CaptureHealthStamp("a@example.com"))
	if v.Allowed || !v.Uncertain {
		t.Fatalf("mid-walk generation change verdict = %+v, want uncertain not-allowed", v)
	}
}

// Round-5: Load installs the snapshot but surfaces partial
// failure as ErrPoolLoadDegraded and stays dirty; intentional
// template service-account skips do not degrade it.
func TestLoadDegradedSurfacesPartialFailure(t *testing.T) {
	p, tokensPath := ownPool(t)
	store := `{
		"a@example.com": {"refresh_token": "enc:v2:not-valid-base64!!!"},
		"b@example.com": {"refresh_token": "refresh-b"}
	}`
	if err := os.WriteFile(tokensPath, []byte(store), 0o600); err != nil {
		t.Fatal(err)
	}
	err := p.Load(context.Background())
	if !errors.Is(err, ErrPoolLoadDegraded) {
		t.Fatalf("Load err = %v, want ErrPoolLoadDegraded", err)
	}
	if !p.ReloadDirty() {
		t.Fatal("pool not dirty after degraded load")
	}
	if p.Size() != 1 {
		t.Fatalf("pool size = %d, want 1 (good account still pooled)", p.Size())
	}

	// Template SA file: intentional skip, no degradation.
	p2, tokensPath2 := ownPool(t)
	if err := os.WriteFile(tokensPath2, []byte(`{"b@example.com":{"refresh_token":"refresh-b"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	template := `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nYOUR_PRIVATE_KEY\n-----END PRIVATE KEY-----\n","client_email":"tpl@example.com"}`
	if err := os.WriteFile(filepath.Join(p2.cfg.CredentialsDir(), "template.json"), []byte(template), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p2.Load(context.Background()); err != nil {
		t.Fatalf("Load with template SA err = %v, want nil", err)
	}
	if p2.ReloadDirty() {
		t.Fatal("pool dirty after clean load with template SA")
	}
}
