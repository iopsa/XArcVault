package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Round 4 #1: canonical fingerprint must not amplify numbers.
// An array of 1e1000000 spellings used to expand each into a
// million-digit big.Rat numerator; now the fingerprint is a fixed
// digest computed from bounded normalized spellings, fast.
func TestCanonicalFingerprintNumberAmplification(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"a":[`)
	for i := 0; i < 10000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString("1e1000000")
	}
	b.WriteString(`]}`)
	parsed, err := decodeRawObject([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	fp := canonicalJSONValue(parsed)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("canonical fingerprint of 10000x1e1000000 took %s", elapsed)
	}
	if len(fp) != 64 {
		t.Fatalf("fingerprint length = %d, want capped 64-char digest", len(fp))
	}
	// Equal values, different spellings: same fingerprint, including
	// huge exponents and plain decimals.
	equal := [][2]string{
		{`{"a":1}`, `{"a":1.0}`},
		{`{"a":1}`, `{"a":10e-1}`},
		{`{"a":0}`, `{"a":-0.00e999999}`},
		{`{"a":1e1000000}`, `{"a":10e999999}`},
		{`{"a":1e1000000}`, `{"a":1.0e1000000}`},
		{`{"a":123.4500e2}`, `{"a":12345}`},
		{`{"a":1e-1000000}`, `{"a":0.1e-999999}`},
	}
	for _, pair := range equal {
		pa, _ := decodeRawObject([]byte(pair[0]))
		pb, _ := decodeRawObject([]byte(pair[1]))
		if canonicalJSONValue(pa) != canonicalJSONValue(pb) {
			t.Errorf("%s vs %s: fingerprints differ, want equal", pair[0], pair[1])
		}
	}
	different := [][2]string{
		{`{"a":1e1000000}`, `{"a":2e1000000}`},
		{`{"a":1e1000000}`, `{"a":1e1000001}`},
		{`{"a":1e1000000}`, `{"a":-1e1000000}`},
		{`{"a":1.5}`, `{"a":1.50e1}`},
	}
	for _, pair := range different {
		pa, _ := decodeRawObject([]byte(pair[0]))
		pb, _ := decodeRawObject([]byte(pair[1]))
		if canonicalJSONValue(pa) == canonicalJSONValue(pb) {
			t.Errorf("%s vs %s: fingerprints equal, want different", pair[0], pair[1])
		}
	}
	// Native Go values (the persist path's raw map) fingerprint the
	// same as the decoded file they were written to.
	native := map[string]interface{}{
		"session_version": int64(0), "totp_last_counter": int64(100),
		"revoked_jtis": map[string]int64{"jti": 123},
		"enabled":      true,
	}
	parsedNative, _ := decodeRawObject([]byte(
		`{"session_version":0,"totp_last_counter":100,"revoked_jtis":{"jti":123},"enabled":true}`))
	if canonicalJSONValue(native) != canonicalJSONValue(parsedNative) {
		t.Fatal("native raw map fingerprint != decoded file fingerprint")
	}
	// Absurd exponent (past int64): stable, bounded, no collision
	// with a different value.
	huge := "1e" + strings.Repeat("9", 100)
	if got := canonicalJSONNumber(huge); len(got) > len(huge)+16 {
		t.Fatalf("canonicalJSONNumber(%s...) = %q, amplified", huge[:12], got)
	}
	if canonicalJSONNumber(huge) == canonicalJSONNumber("2e"+strings.Repeat("9", 100)) {
		t.Fatal("absurd-exponent fallback collided distinct values")
	}
}

// Round 4 #3: warn-continue (ErrInstanceLockUnavailable) only for
// absent lock + read-only directory. An existing non-regular or
// unopenable lock is fatal.
func TestInstanceLockUnavailableClassification(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "oauth_config.json")
	lockPath := filepath.Join(dir, "oauth_config.json.lock")

	// Existing directory at the lock path: fatal, not unavailable.
	if err := os.Mkdir(lockPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireInstanceLock(cfgPath); err == nil ||
		errors.Is(err, ErrInstanceLockUnavailable) || errors.Is(err, ErrInstanceLocked) {
		t.Fatalf("directory lock = %v, want fatal non-unavailable", err)
	}
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	// Existing symlink (even to a regular file / /dev/null): fatal,
	// never followed.
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, lockPath); err == nil {
		if _, err := AcquireInstanceLock(cfgPath); err == nil ||
			errors.Is(err, ErrInstanceLockUnavailable) {
			t.Fatalf("symlink lock = %v, want fatal non-unavailable", err)
		}
		if err := os.Remove(lockPath); err != nil {
			t.Fatal(err)
		}
	}
	// Normal acquire still works after all that.
	lock, err := AcquireInstanceLock(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	lock.Release()
}

// Round 4 #6: symlink resolution depth cap (~40) with an error
// instead of unbounded recursion on loops / long dangling chains.
func TestResolveConfigPathSymlinkDepthCap(t *testing.T) {
	dir := t.TempDir()
	// Loop a -> b -> a.
	a := filepath.Join(dir, "a.json")
	b := filepath.Join(dir, "b.json")
	if err := os.Symlink(b, a); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveConfigPath(a); err == nil ||
		!strings.Contains(err.Error(), "too many levels of symbolic links") {
		t.Fatalf("symlink loop resolve = %v, want depth-cap error", err)
	}
	if _, err := AcquireInstanceLock(a); err == nil ||
		errors.Is(err, ErrInstanceLockUnavailable) {
		t.Fatalf("symlink loop lock = %v, want fatal depth error", err)
	}
	// Long dangling chain over the cap.
	prev := filepath.Join(dir, "missing-target.json")
	for i := 0; i < maxSymlinkDepth+5; i++ {
		link := filepath.Join(dir, fmt.Sprintf("chain-%d.json", i))
		if err := os.Symlink(prev, link); err != nil {
			t.Fatal(err)
		}
		prev = link
	}
	if _, err := resolveConfigPath(prev); err == nil {
		t.Fatal("over-long dangling chain resolved without error")
	}
	// Short dangling chain still resolves to the target.
	short := filepath.Join(dir, "short.json")
	if err := os.Symlink(filepath.Join(dir, "real.json"), short); err != nil {
		t.Fatal(err)
	}
	got, err := resolveConfigPath(short)
	if err != nil || filepath.Base(got) != "real.json" {
		t.Fatalf("short dangling chain = %q, %v; want real.json", got, err)
	}
}

// Round 4 #9 (load side): primary_download_account is trimmed and
// lowercased at load so it matches canonical pool emails.
func TestPrimaryDownloadAccountNormalizedAtLoad(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BASE_DIR", dir)
	t.Setenv("CREDENTIALS_DIR", filepath.Join(dir, "credentials"))
	path := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc","primary_download_account":"  User@Example.COM "}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.PrimaryDownloadAccount(); got != "user@example.com" {
		t.Fatalf("PrimaryDownloadAccount = %q, want user@example.com", got)
	}
}

// Round 4 #10: validateEnv skips whitespace-only values (treated as
// unset), while real invalid values still fail.
func TestValidateEnvWhitespaceOnlySkipped(t *testing.T) {
	for _, name := range []string{
		"ADMIN_DOMAIN_ONLY", "ACCOUNT_STORAGE_CAP_BYTES",
		"MAX_UPLOAD_BYTES", "TOKEN_ENCRYPTION_KEY",
		"BACKEND_URL", "AUTH_URL", "PORT", "BIND_ADDR", "APP_DOMAIN",
	} {
		t.Setenv(name, "  \t ")
	}
	if err := validateEnv(); err != nil {
		t.Fatalf("validateEnv with whitespace-only values = %v, want nil", err)
	}
	t.Setenv("MAX_UPLOAD_BYTES", "not-a-number")
	if err := validateEnv(); err == nil {
		t.Fatal("validateEnv accepted invalid MAX_UPLOAD_BYTES")
	}
	t.Setenv("MAX_UPLOAD_BYTES", " ")
	t.Setenv("ADMIN_DOMAIN_ONLY", "maybe")
	if err := validateEnv(); err == nil {
		t.Fatal("validateEnv accepted invalid ADMIN_DOMAIN_ONLY")
	}
}
