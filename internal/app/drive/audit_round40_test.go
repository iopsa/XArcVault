package drive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// Round 40 low: a negative quota limit is garbage data,
// not an unlimited account -- it must not fall into the
// limit==0 "10 TB" estimate. A genuine 0 still does.
func TestRound40QuotaNegativeLimitNotUnlimited(t *testing.T) {
	quota := func(t *testing.T, limit string) AccountQuota {
		t.Helper()
		p, _ := ownPool(t)
		mux := http.NewServeMux()
		mux.HandleFunc("/drive/v3/about", func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"storageQuota": map[string]interface{}{
					"limit": limit, "usage": "100",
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
		return p.CheckAccountQuota(context.Background(), stamp, svc)
	}

	neg := quota(t, "-5")
	if neg.Limit != 0 || neg.ActualLimit != 0 || neg.Free != 0 {
		t.Fatalf("negative limit quota=%+v, want all zero (no 10TB estimate)", neg)
	}
	unlimited := quota(t, "0")
	if unlimited.Limit <= 0 || unlimited.Free <= 0 {
		t.Fatalf("unlimited quota=%+v, want the 10TB estimate", unlimited)
	}
}
