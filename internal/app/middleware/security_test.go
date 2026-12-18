package middleware

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"xarcvault/internal/app/crypto"
)

// Regression: a download ticket must never act as an admin session.
func TestDownloadTicketRejectedAsAdmin(t *testing.T) {
	cfg := testConfig(t)
	ticket, err := crypto.SignDownloadTicket(cfg.SecretKey(), "file123", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	handler := RequireAuth(cfg)(okHandler())
	for name, req := range map[string]*http.Request{
		"bearer": func() *http.Request {
			r := httptest.NewRequest("GET", "/api/admin/backup", nil)
			r.Header.Set("Authorization", "Bearer "+ticket)
			return r
		}(),
		"cookie": func() *http.Request {
			r := httptest.NewRequest("GET", "/api/admin/backup", nil)
			r.AddCookie(&http.Cookie{Name: SessionCookieName, Value: ticket})
			return r
		}(),
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s ticket as admin: got %d, want 401", name, rec.Code)
		}
	}
}

// Regression: ticket scope is enforced however the ticket is presented,
// and a stale session cookie does not block a valid ?ticket=.
func TestDownloadAuthTicketScopeAndStaleCookie(t *testing.T) {
	cfg := testConfig(t)
	ticket, err := crypto.SignDownloadTicket(cfg.SecretKey(), "file123", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	handler := RequireDownloadAuth(cfg)(okHandler())
	serve := func(req *http.Request, fileID string) int {
		req.SetPathValue("file_id", fileID)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}

	// Ticket via Bearer for another file: rejected.
	req := httptest.NewRequest("GET", "/api/download/other456", nil)
	req.Header.Set("Authorization", "Bearer "+ticket)
	if code := serve(req, "other456"); code != http.StatusUnauthorized {
		t.Errorf("bearer ticket other file: got %d, want 401", code)
	}
	// Ticket via Bearer for its own file: allowed.
	req = httptest.NewRequest("GET", "/api/download/file123", nil)
	req.Header.Set("Authorization", "Bearer "+ticket)
	if code := serve(req, "file123"); code != http.StatusOK {
		t.Errorf("bearer ticket own file: got %d, want 200", code)
	}
	// Stale cookie + valid query ticket: allowed.
	req = httptest.NewRequest("GET", "/api/download/file123?ticket="+ticket, nil)
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: "stale-garbage"})
	if code := serve(req, "file123"); code != http.StatusOK {
		t.Errorf("stale cookie + ticket: got %d, want 200", code)
	}
	// Admin session still downloads any file.
	admin, err := crypto.SignAdmin(cfg.SecretKey(), time.Minute, cfg.SessionVersion())
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest("GET", "/api/download/anything", nil)
	req.Header.Set("Authorization", "Bearer "+admin)
	if code := serve(req, "anything"); code != http.StatusOK {
		t.Errorf("admin any file: got %d, want 200", code)
	}
}

// Regression: totp_required (200) must not erase recorded failures, so
// alternating wrong codes with password-only requests still hits the limit.
func TestLoginLimiterTOTPBruteForce(t *testing.T) {
	limiter := NewLimiter(5, 15*time.Minute, "blocked", true)
	outcome := http.StatusBadRequest // wrong TOTP code
	handler := limiter.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(outcome)
	}))
	serve := func() int {
		req := httptest.NewRequest("POST", "/api/auth/login", nil)
		req.RemoteAddr = "203.0.113.7:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	for i := 0; i < 4; i++ {
		if code := serve(); code != http.StatusBadRequest {
			t.Fatalf("wrong code %d: got %d", i, code)
		}
	}
	outcome = http.StatusOK // totp_required / success: neutral
	if code := serve(); code != http.StatusOK {
		t.Fatalf("neutral request: got %d", code)
	}
	outcome = http.StatusBadRequest
	if code := serve(); code != http.StatusBadRequest {
		t.Fatalf("fifth failure: got %d, want 400 (recorded)", code)
	}
	if code := serve(); code != http.StatusTooManyRequests {
		t.Fatalf("after limit: got %d, want 429", code)
	}
}

// Regression: parallel attempts are bounded by atomic slot reservation.
func TestLoginLimiterParallelBounded(t *testing.T) {
	limiter := NewLimiter(5, 15*time.Minute, "blocked", true)
	release := make(chan struct{})
	handler := limiter.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusBadRequest)
	}))
	var wg sync.WaitGroup
	codes := make(chan int, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest("POST", "/api/auth/login", nil)
			req.RemoteAddr = "203.0.113.8:1234"
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			codes <- rec.Code
		}()
	}
	// Let the first wave reserve slots / get blocked, then release handlers.
	time.Sleep(200 * time.Millisecond)
	close(release)
	wg.Wait()
	close(codes)
	ran, blocked := 0, 0
	for code := range codes {
		switch code {
		case http.StatusBadRequest:
			ran++
		case http.StatusTooManyRequests:
			blocked++
		}
	}
	if ran != 5 || blocked != 15 {
		t.Fatalf("parallel attempts: ran=%d blocked=%d, want 5/15", ran, blocked)
	}
}
