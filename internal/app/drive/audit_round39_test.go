package drive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// Round 39 lows: quota probe clamps negative limit/usage,
// errStatusForLog whitelists alphabetic Reasons only,
// safeKeyForLog carries no length, duplicate token-store
// key renders as a ref not the raw email.
func TestRound39DriveLows(t *testing.T) {
	// Reason whitelist [A-Za-z]+.
	for _, tc := range []struct{ reason, want string }{
		{"quotaExceeded", "status 403 quotaExceeded"},
		{"user@example.com", "status 403"},
		{"insufficient File Permissions", "status 403"},
		{"reason123", "status 403"},
		{"", "status 403"},
	} {
		err := &googleapi.Error{Code: 403,
			Errors: []googleapi.ErrorItem{{Reason: tc.reason}}}
		if got := errStatusForLog(err); got != tc.want {
			t.Fatalf("errStatusForLog(reason=%q)=%q, want %q", tc.reason, got, tc.want)
		}
	}
	if got := safeKeyForLog("user@example.com"); strings.Contains(got, "chars") ||
		strings.Contains(got, "user@example.com") || !strings.HasPrefix(got, "ref:") {
		t.Fatalf("safeKeyForLog=%q, want bare ref", got)
	}
	err := checkTokenStoreTopLevelKeys([]byte(
		`{"user@example.com":{},"user@example.com":{}}`))
	if err == nil {
		t.Fatal("duplicate account key accepted")
	}
	if strings.Contains(err.Error(), "user@example.com") ||
		!strings.Contains(err.Error(), LogRef("user@example.com")) {
		t.Fatalf("duplicate key error leaks raw email: %v", err)
	}

	// Quota clamp: negative limit/usage from upstream.
	p, _ := ownPool(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/about", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"storageQuota": map[string]interface{}{
				"limit": "-5", "usage": "-100",
			},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		t.Fatal(err)
	}
	p.SetClient("a@example.com", svc)
	stamp := p.CaptureHealthStamp("a@example.com")
	q := p.CheckAccountQuota(context.Background(), stamp, svc)
	if q.Usage != 0 {
		t.Fatalf("usage=%d, want clamped 0", q.Usage)
	}
	if q.ActualLimit < 0 || q.Limit < 0 || q.Free < 0 {
		t.Fatalf("quota not clamped: %+v", q)
	}
	if q.Free > q.Limit {
		t.Fatalf("free=%d exceeds limit=%d after clamp", q.Free, q.Limit)
	}
}
