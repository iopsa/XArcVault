package handlers

import (
	"context"
	"encoding/base32"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/crypto"
)

// Round 14: OAuth probe 2xx handling and the TOTP secret cap on
// verify paths.

// An empty or unparseable 2xx from the token endpoint is not
// Google accepting the credentials; only a parsed access_token
// 2xx or invalid_grant at 400 counts. Redirects stay unfollowed.
func TestProbeGoogleCredentialsRound14(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"200 empty", 200, "", false},
		{"204 empty", 204, "", false},
		{"200 html", 200, "<html>proxy</html>", false},
		{"200 empty object", 200, `{}`, false},
		{"200 null", 200, `null`, false},
		{"200 access token", 200, `{"access_token":"ya29.x","token_type":"Bearer"}`, true},
		{"200 access token trailing junk", 200, `{"access_token":"ya29.x"}junk`, false},
		{"200 empty access token", 200, `{"access_token":""}`, false},
		{"400 invalid_grant", 400, `{"error":"invalid_grant"}`, true},
		{"400 invalid_grant trailing junk", 400, `{"error":"invalid_grant"}junk`, false},
		{"200 invalid_grant", 200, `{"error":"invalid_grant"}`, false},
		{"302 invalid_grant", 302, `{"error":"invalid_grant"}`, false},
		{"500 invalid_grant", 500, `{"error":"invalid_grant"}`, false},
		{"400 invalid_client", 400, `{"error":"invalid_client"}`, false},
	}
	old := googleTokenURL
	defer func() { googleTokenURL = old }()
	for _, c := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(c.status)
			_, _ = w.Write([]byte(c.body))
		}))
		googleTokenURL = srv.URL
		ok, msg := probeGoogleCredentials(context.Background(),
			"id.apps.googleusercontent.com", "secret", "https://example.com/cb")
		srv.Close()
		if ok != c.want {
			t.Errorf("%s: probe = %v (%s), want %v", c.name, ok, msg, c.want)
		}
	}
}

// The verify paths cap the stored secret at 64 decoded bytes: a
// 64-byte secret verifies, a 65-byte secret fails even with its
// mathematically correct code, and a huge secret is rejected by
// encoded length before decoding.
func TestVerifyTOTPCounterCappedRound14(t *testing.T) {
	now := time.Now()
	secretOf := func(n int) string {
		return strings.TrimRight(base32.StdEncoding.EncodeToString(make([]byte, n)), "=")
	}
	for _, n := range []int{16, 20, 64} {
		secret := secretOf(n)
		code, err := crypto.TOTPCode(secret, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := verifyTOTPCounterCapped(secret, code, now); !ok {
			t.Errorf("%d-byte secret: correct code rejected", n)
		}
	}
	for _, n := range []int{65, 128} {
		secret := secretOf(n)
		// The crypto layer may itself refuse to compute a code
		// for an oversized secret; either way verification at
		// this layer must fail closed.
		code, err := crypto.TOTPCode(secret, now)
		if err != nil {
			code = "000000"
		}
		if _, ok := verifyTOTPCounterCapped(secret, code, now); ok {
			t.Errorf("%d-byte secret: oversized secret verified", n)
		}
		if _, ok := totpSecretDecodedLenCapped(secret); ok {
			t.Errorf("%d-byte secret: decoded-length cap passed", n)
		}
	}
	if _, ok := totpSecretDecodedLenCapped(strings.Repeat("A", 1<<20)); ok {
		t.Error("huge secret passed the encoded-length cap")
	}
	// Spaced spelling of a within-cap secret still counts by its
	// decoded length (the decoder strips spaces).
	spaced := strings.Join(strings.Split(secretOf(20), ""), " ")
	if n, ok := totpSecretDecodedLenCapped(spaced); !ok || n != 20 {
		t.Errorf("spaced 20-byte secret: n=%d ok=%v, want 20/true", n, ok)
	}
}
