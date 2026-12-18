package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// frameAncestorsDirective extracts the frame-ancestors directive from
// a CSP header value ("" when absent). The full CSP also contains
// object-src 'none', so assertions must be directive-scoped.
func frameAncestorsDirective(csp string) string {
	for _, directive := range strings.Split(csp, ";") {
		directive = strings.TrimSpace(directive)
		if strings.HasPrefix(directive, "frame-ancestors") {
			return directive
		}
	}
	return ""
}

// Round 9 #1: the PDF preview iframes GET
// /api/download/{file_id}?inline=1, but every response carried
// X-Frame-Options: DENY and frame-ancestors 'none', so the browser
// refused to render the preview. Framing must be relaxed (SAMEORIGIN
// + frame-ancestors 'self' and the exact panel origins, for split
// panel/backend hosts) only for a successful inline preview
// response; attachment downloads, the panel, and failed inline
// requests keep DENY / 'none'.
func TestInlinePreviewFramingHeaders(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	// Split deployment: downloads from the api host, panel/auth on
	// its own host. Both (and the apex) must be frame ancestors.
	t.Setenv("BACKEND_URL", "https://api.vault.test")
	t.Setenv("AUTH_URL", "https://panel.vault.test")
	cfg := testConfig(t)

	serve := func(method, target string, status int, disposition string) *httptest.ResponseRecorder {
		handler := New(cfg).Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if disposition != "" {
				w.Header().Set("Content-Disposition", disposition)
			}
			w.Header().Set("Content-Type", "application/pdf")
			w.WriteHeader(status)
			_, _ = w.Write([]byte("%PDF-fake"))
		}))
		req := httptest.NewRequest(method, target, nil)
		req.Host = "api.vault.test"
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	inline := `inline; filename="doc.pdf"; filename*=UTF-8''doc.pdf`
	attachment := `attachment; filename="doc.pdf"; filename*=UTF-8''doc.pdf`

	for _, status := range []int{http.StatusOK, http.StatusPartialContent} {
		rec := serve("GET", "/api/download/file123?inline=1", status, inline)
		if got := rec.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
			t.Errorf("inline %d: X-Frame-Options = %q, want SAMEORIGIN", status, got)
		}
		ancestors := frameAncestorsDirective(rec.Header().Get("Content-Security-Policy"))
		for _, want := range []string{
			"'self'",
			"https://vault.test",       // apex panel
			"https://api.vault.test",   // backend origin
			"https://panel.vault.test", // split AUTH_URL panel origin
		} {
			if !strings.Contains(ancestors, want) {
				t.Errorf("inline %d: frame-ancestors = %q, want it to include %s", status, ancestors, want)
			}
		}
		if strings.Contains(ancestors, "'none'") || strings.Contains(ancestors, "*") {
			t.Errorf("inline %d: frame-ancestors = %q, must not contain 'none' or a wildcard", status, ancestors)
		}
		// Round-2: the framing relaxation must preserve the
		// download sandbox (opaque origin; allow-scripts only so
		// the browser PDF viewer renders).
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "; sandbox allow-scripts") ||
			strings.Contains(csp, "allow-same-origin") {
			t.Errorf("inline %d: CSP = %q, want sandbox allow-scripts without allow-same-origin", status, csp)
		}
	}

	denied := []struct {
		name        string
		method      string
		target      string
		status      int
		disposition string
	}{
		{"attachment download", "GET", "/api/download/file123", http.StatusOK, attachment},
		{"attachment disposition despite inline=1", "GET", "/api/download/file123?inline=1", http.StatusOK, attachment},
		{"inline auth failure", "GET", "/api/download/file123?inline=1", http.StatusUnauthorized, ""},
		{"inline not found", "GET", "/api/download/file123?inline=1", http.StatusNotFound, ""},
		{"inline disposition on error status", "GET", "/api/download/file123?inline=1", http.StatusNotFound, inline},
		{"panel", "GET", "/", http.StatusOK, ""},
		{"inline=1 on another route", "GET", "/api/files?inline=1", http.StatusOK, inline},
		{"inline=1 on ticket sub-route", "GET", "/api/download/file123/ticket?inline=1", http.StatusOK, inline},
		{"inline=0", "GET", "/api/download/file123?inline=0", http.StatusOK, inline},
		{"inline=true is not the preview flag", "GET", "/api/download/file123?inline=true", http.StatusOK, inline},
		{"HEAD inline", "HEAD", "/api/download/file123?inline=1", http.StatusOK, inline},
	}
	for _, c := range denied {
		rec := serve(c.method, c.target, c.status, c.disposition)
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s: X-Frame-Options = %q, want DENY", c.name, got)
		}
		if got := frameAncestorsDirective(rec.Header().Get("Content-Security-Policy")); got != "frame-ancestors 'none'" {
			t.Errorf("%s: frame-ancestors = %q, want frame-ancestors 'none'", c.name, got)
		}
	}
}

// Round 9 #1 (ticket scope): relaxing framing must not weaken
// download authorization. A ticket minted for one file still cannot
// fetch another file inline, and that rejection keeps DENY; the
// same ticket on its own file gets the preview framing.
func TestInlinePreviewTicketScopeStillEnforced(t *testing.T) {
	t.Setenv("APP_DOMAIN", "vault.test")
	t.Setenv("PORT", "3098")
	cfg := testConfig(t)

	download := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Disposition", `inline; filename="doc.pdf"`)
		w.Header().Set("Content-Type", "application/pdf")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("%PDF-fake"))
	})
	handler := New(cfg).Wrap(RequireDownloadAuth(cfg)(download))

	ticket := boundTicket(t, cfg, "file123")
	serve := func(fileID, query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/api/download/"+fileID+"?inline=1"+query, nil)
		req.Host = "vault.test"
		req.RemoteAddr = "127.0.0.1:1234"
		req.SetPathValue("file_id", fileID)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	rec := serve("file123", "&ticket="+ticket)
	if rec.Code != http.StatusOK {
		t.Fatalf("ticket for same file inline: got %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Errorf("ticket for same file inline: X-Frame-Options = %q, want SAMEORIGIN", got)
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"ticket for other file": serve("other456", "&ticket="+ticket),
		"no ticket":             serve("file123", ""),
	} {
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s inline: got %d, want 401", name, rec.Code)
		}
		if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("%s inline: X-Frame-Options = %q, want DENY", name, got)
		}
		if got := frameAncestorsDirective(rec.Header().Get("Content-Security-Policy")); got != "frame-ancestors 'none'" {
			t.Errorf("%s inline: frame-ancestors = %q, want frame-ancestors 'none'", name, got)
		}
	}
}
