package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// M1: a destination folder whose ancestry cannot be proven
// (Drive error on the walk) is 503, not a misleading 403
// "outside the archive".
func TestCheckDestFolderUncertainIs503(t *testing.T) {
	cfg := testConfig(t) // root_folder_id = "abc"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":500,"message":"boom"}}`))
	}))
	defer srv.Close()
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"),
		option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	pool := drive.NewPool(cfg)
	status, _, ok := checkDestFolder(context.Background(), cfg, pool, svc, "folder123", pool.CaptureHealthStamp("a@example.com"))
	if ok || status != http.StatusServiceUnavailable {
		t.Fatalf("checkDestFolder uncertain: status=%d ok=%v, want 503/false", status, ok)
	}
}

// Low: audit details strip Cf/C1 visual-spoofing characters,
// while filenames (sanitizeName/stripControl) keep ZWJ.
func TestStripAuditUnsafe(t *testing.T) {
	in := "a\u200bb\u202ec\u0085d\ufeffe\x01f"
	if got := stripAuditUnsafe(in); got != "abcdef" {
		t.Fatalf("stripAuditUnsafe = %q, want %q", got, "abcdef")
	}
	if got := stripControl("a\u200db"); !strings.Contains(got, "\u200d") {
		t.Fatalf("stripControl removed ZWJ from a name: %q", got)
	}
}
