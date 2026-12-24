package drive

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"drivestash/internal/app/config"
	"drivestash/internal/app/crypto"

	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
)

// testPool builds a Pool backed by a throwaway config + credentials dir. It is
// created once because config.Load is a sync.Once; every test shares it and
// writes its own account keys into the same token file.
var (
	testPoolOnce sync.Once
	testPoolInst *Pool
	testPoolPath string
	testDir      string
)

// TestMain keeps the throwaway data dir alive for every test in the package
// (t.TempDir would be removed when the first test ends).
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "drivestash-drive-test-")
	if err != nil {
		panic(err)
	}
	testDir = dir
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func testPool(t *testing.T) (*Pool, string) {
	t.Helper()
	testPoolOnce.Do(func() {
		dir := testDir
		cfgPath := filepath.Join(dir, "oauth_config.json")
		content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc"}`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		credsDir := filepath.Join(dir, "credentials")
		if err := os.Mkdir(credsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CONFIG_PATH", cfgPath)
		t.Setenv("CREDENTIALS_DIR", credsDir)
		t.Setenv("BASE_DIR", dir)
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		testPoolInst = NewPool(cfg)
		testPoolPath = filepath.Join(credsDir, "oauth_tokens.json")
	})
	return testPoolInst, testPoolPath
}

func TestTokenEncryptionRoundtrip(t *testing.T) {
	p, tokensPath := testPool(t)

	plain := map[string]TokenRecord{
		"a@example.com": {
			Token:        "access-plain",
			RefreshToken: "refresh-plain",
			ClientSecret: "secret-plain",
			Scopes:       []string{"https://www.googleapis.com/auth/drive"},
		},
	}
	data, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tokensPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	// Legacy plaintext is readable as-is.
	got := p.ReadTokens()
	if got["a@example.com"].RefreshToken != "refresh-plain" {
		t.Fatalf("legacy plaintext not read: %+v", got["a@example.com"])
	}

	// Any mutation rewrites the whole store encrypted.
	if err := p.MutateTokens(func(map[string]TokenRecord) error { return nil }); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(tokensPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"access-plain", "refresh-plain", "secret-plain"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("secret %q stored in plaintext: %s", secret, raw)
		}
	}
	if !strings.Contains(string(raw), crypto.EncPrefixV2) {
		t.Fatalf("expected encrypted values, got: %s", raw)
	}

	// The encrypted store decrypts back to the original values.
	again := p.ReadTokens()
	if again["a@example.com"].RefreshToken != "refresh-plain" {
		t.Fatalf("roundtrip failed: %+v", again["a@example.com"])
	}
	if again["a@example.com"].ClientSecret != "secret-plain" {
		t.Fatalf("client secret roundtrip failed: %+v", again["a@example.com"])
	}
}

func TestReadTokensSkipsUndecryptableRecord(t *testing.T) {
	p, tokensPath := testPool(t)

	// A record whose ciphertext cannot be opened must not break the pool load.
	stored := map[string]TokenRecord{
		"good@example.com": {RefreshToken: "good-token"},
		"bad@example.com":  {RefreshToken: crypto.EncPrefix + "garbage"},
	}
	data, _ := json.Marshal(stored)
	if err := os.WriteFile(tokensPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	got := p.ReadTokens()
	if _, ok := got["bad@example.com"]; ok {
		t.Fatalf("undecryptable record should be skipped: %+v", got)
	}
	if got["good@example.com"].RefreshToken != "good-token" {
		t.Fatalf("readable record lost: %+v", got)
	}
}

func TestEnsureTokensEncrypted(t *testing.T) {
	p, tokensPath := testPool(t)

	plain := map[string]TokenRecord{"m@example.com": {RefreshToken: "plain-refresh"}}
	data, _ := json.Marshal(plain)
	if err := os.WriteFile(tokensPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := p.EnsureTokensEncrypted(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(tokensPath)
	if strings.Contains(string(raw), "plain-refresh") {
		t.Fatalf("store still has plaintext after migration: %s", raw)
	}

	// A second call must not double-encrypt.
	if err := p.EnsureTokensEncrypted(); err != nil {
		t.Fatal(err)
	}
	if got := p.ReadTokens(); got["m@example.com"].RefreshToken != "plain-refresh" {
		t.Fatalf("migration broke the token: %+v", got["m@example.com"])
	}
}

func TestIsTokenRevoked(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"unrelated", errors.New("connection reset"), false},
		{
			"oauth invalid_grant",
			&oauth2.RetrieveError{ErrorCode: "invalid_grant", ErrorDescription: "Token has been expired or revoked."},
			true,
		},
		{
			"googleapi revoked",
			&googleapi.Error{Code: http.StatusUnauthorized, Message: "Token has been revoked"},
			true,
		},
		{
			"wrapped string",
			errors.New("Get: oauth2: cannot fetch token: 400 Bad Request\nResponse: {\"error\":\"invalid_grant\"}"),
			true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTokenRevoked(tc.err); got != tc.want {
				t.Fatalf("isTokenRevoked(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
