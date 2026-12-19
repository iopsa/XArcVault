package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 14 H1: the capped persist marshal must be byte-identical
// to json.MarshalIndent for normal configs, and its size
// estimate exact for the shapes a raw config map carries.
func TestMarshalIndentCappedByteIdentical(t *testing.T) {
	cases := []map[string]interface{}{
		{},
		{"secret_key": "abc", "session_version": int64(3), "admin_domain_only": true},
		{
			"nested":  map[string]interface{}{"a": []interface{}{1.0, "x<y>&z", nil, false}, "empty_obj": map[string]interface{}{}, "empty_arr": []interface{}{}},
			"big":     json.Number("123456789012345678901234567890"),
			"exp":     json.Number("1e1000000"),
			"unicode": "héllo\u2028world \"quoted\" \\ tab\t",
			"jtis":    map[string]int64{"a": 1700000000, "b": 1700000100},
			"list":    []interface{}{[]interface{}{[]interface{}{"deep"}}, "tail"},
		},
	}
	for i, raw := range cases {
		want, err := json.MarshalIndent(raw, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		got, err := marshalIndentCapped(raw, maxConfigFileBytes)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("case %d: capped marshal differs\n got: %s\nwant: %s", i, got, want)
		}
		est, err := indentedJSONSize(raw, 0, maxConfigFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		if est != int64(len(want)) {
			t.Errorf("case %d: estimate %d, actual %d", i, est, len(want))
		}
	}
	// A cap below the output size refuses instead of truncating.
	raw := map[string]interface{}{"k": strings.Repeat("v", 4096)}
	if _, err := marshalIndentCapped(raw, 1024); !errors.Is(err, errConfigTooLarge) {
		t.Errorf("oversized marshal err = %v, want errConfigTooLarge", err)
	}
}

// Round 14 H1: a compact deeply-nested unknown value expands
// quadratically under indentation; it must be refused by the
// pre-encode estimate, not materialised first.
func TestMarshalIndentCappedRejectsDeepNesting(t *testing.T) {
	var nested interface{} = "leaf"
	for i := 0; i < 20000; i++ {
		nested = []interface{}{nested}
	}
	raw := map[string]interface{}{"unknown": nested}
	if _, err := marshalIndentCapped(raw, maxConfigFileBytes); !errors.Is(err, errConfigTooLarge) {
		t.Errorf("deep nesting err = %v, want errConfigTooLarge", err)
	}
	est, err := indentedJSONSize(raw, 0, maxConfigFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	if est != maxConfigFileBytes+1 {
		t.Errorf("estimate = %d, want saturated cap+1 (%d)", est, maxConfigFileBytes+1)
	}
}

// Round 14 H1, end to end: a config file carrying a deeply
// nested unknown key loads (compact form is small) but a persist
// refuses the indented expansion and leaves the file untouched.
func TestPersistRejectsDeepNestedUnknownKey(t *testing.T) {
	depth := 9000
	nested := strings.Repeat("[", depth) + `"x"` + strings.Repeat("]", depth)
	content := `{"secret_key":"3f9a1c7e52b84d06a1f3c95e207b4d689a2f51c3e8076b49d1a5f3c6e9027b48",` +
		`"token_encryption_key":"9f2c41aa07b3d5e618f04a2b7c91d3e5f6081a4b2c3d4e5f60718293a4b5c6d7",` +
		`"admin_password_hash":"$2a$10$abcdefghijklmnopqrstuuVzvzvzvzvzvzvzvzvzvzvzvzvzvz",` +
		`"unknown_deep":` + nested + `}`
	path := writeConfig(t, content)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	err = cfg.ApplyOAuthCredentials("cid.apps.googleusercontent.com", "", "https://example.com/cb")
	if err == nil {
		t.Fatal("persist of deep-nested config succeeded, want cap refusal")
	}
	if !errors.Is(err, errConfigTooLarge) {
		t.Fatalf("persist err = %v, want errConfigTooLarge", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("config file changed despite refused persist")
	}
}

// Round 14: capped state-file reads refuse oversized and
// non-regular files, follow symlinks to regular files, and
// preserve IsNotExist.
func TestReadFileCappedRound14(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "oauth_config.json")
	if err := os.WriteFile(regular, []byte(`{"a":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := readFileCapped(regular, maxConfigFileBytes)
	if err != nil || string(data) != `{"a":1}` {
		t.Fatalf("regular read = %q, %v", data, err)
	}
	if _, err := readFileCapped(regular, 4); !errors.Is(err, errConfigTooLarge) {
		t.Errorf("oversized read err = %v, want errConfigTooLarge", err)
	}
	if _, err := readFileCapped(filepath.Join(dir, "absent.json"), 1024); !os.IsNotExist(err) {
		t.Errorf("absent read err = %v, want IsNotExist", err)
	}
	if _, err := readFileCapped(dir, 1024); err == nil || errors.Is(err, errConfigTooLarge) {
		t.Errorf("directory read err = %v, want non-regular refusal", err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(regular, link); err == nil {
		data, err := readFileCapped(link, maxConfigFileBytes)
		if err != nil || string(data) != `{"a":1}` {
			t.Errorf("symlink-to-regular read = %q, %v", data, err)
		}
	}
	// A sparse file over the config cap is refused from its stat
	// size, without being read.
	big := filepath.Join(dir, "big.json")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxConfigFileBytes + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := readFileCapped(big, maxConfigFileBytes); !errors.Is(err, errConfigTooLarge) {
		t.Errorf("sparse oversized read err = %v, want errConfigTooLarge", err)
	}
	if _, err := Load(big); err == nil {
		t.Error("Load of oversized config succeeded")
	}
}

// Round 14 M2: the weak token-key warning must be truthful —
// export of a legacy weak key still works for migration, import
// of one is rejected; it must not claim export fails.
func TestWeakTokenKeyWarningTruthfulRound14(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"3f9a1c7e52b84d06a1f3c95e207b4d689a2f51c3e8076b49d1a5f3c6e9027b48","token_encryption_key":"weak","admin_password_hash":"$2a$10$abcdefghijklmnopqrstuuVzvzvzvzvzvzvzvzvzvzvzvzvzvz"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(cfg.Warnings(), "\n")
	if !strings.Contains(joined, "exported for migration") {
		t.Errorf("warning does not say export still works:\n%s", joined)
	}
	if !strings.Contains(joined, "importing a backup with a short/weak token_encryption_key is rejected") {
		t.Errorf("warning does not say import is rejected:\n%s", joined)
	}
	if strings.Contains(joined, "export will fail") {
		t.Errorf("warning still claims export fails:\n%s", joined)
	}
}
