package config

import "testing"

// Round 27 (Low): U+FEFF padding survived Go's TrimSpace but is
// stripped by the panel's JavaScript .trim(), so a FEFF-padded
// username/root/client_id loaded as-is yet could never be typed
// back through the UI to match. TrimIdentifier strips FEFF
// alongside whitespace (repeatedly, for mixed padding) and the
// loader applies it to every non-secret identifier field.
// Secrets are never touched.
func TestTrimIdentifierStripsFEFFAndWhitespace(t *testing.T) {
	for in, want := range map[string]string{
		"boss":                     "boss",
		" boss ":                   "boss",
		"\uFEFFboss":               "boss",
		"boss\uFEFF":               "boss",
		"\uFEFF boss \uFEFF":       "boss",
		" \uFEFF\uFEFFboss\uFEFF ": "boss",
		"\uFEFF":                   "",
		" \uFEFF ":                 "",
		"bo\uFEFFss":               "bo\uFEFFss", // internal: validators reject
	} {
		if got := TrimIdentifier(in); got != want {
			t.Errorf("TrimIdentifier(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidGoogleClientID(t *testing.T) {
	valid := []string{
		"x.apps.googleusercontent.com",
		"123-abc.apps.googleusercontent.com",
	}
	for _, id := range valid {
		if !ValidGoogleClientID(id) {
			t.Errorf("ValidGoogleClientID(%q) = false, want true", id)
		}
	}
	invalid := []string{
		"",
		"garbage",
		"123-abc.example.com",
		".apps.googleusercontent.com.evil.com",
		"a b.apps.googleusercontent.com",      // internal space
		"a\uFEFFb.apps.googleusercontent.com", // internal FEFF
		" x.apps.googleusercontent.com",       // untrimmed: callers trim first
	}
	for _, id := range invalid {
		if ValidGoogleClientID(id) {
			t.Errorf("ValidGoogleClientID(%q) = true, want false", id)
		}
	}
}

// Round 27: the URL canonicalizer strips FEFF padding like
// whitespace and rejects internal FEFF, without rejecting
// ordinary URLs (the cutset must not swallow the letters of
// the escape itself).
func TestCanonicalURLFEFF(t *testing.T) {
	got, err := CanonicalOriginURL("\uFEFF https://future.example.com \uFEFF")
	if err != nil || got != "https://future.example.com" {
		t.Errorf("CanonicalOriginURL(FEFF-padded) = %q, %v", got, err)
	}
	if _, err := CanonicalOriginURL("https://future.example.com/\uFEFFpath"); err == nil {
		t.Error("CanonicalOriginURL with internal FEFF accepted, want rejection")
	}
	if got, err := CanonicalOriginURL("\uFEFF"); err != nil || got != "" {
		t.Errorf("CanonicalOriginURL(FEFF-only) = %q, %v, want empty", got, err)
	}
}

func TestFEFFPaddedIdentifiersNormalizedAtLoad(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"\ufefftest-secret-key-0123456789abcdef\ufeff","token_encryption_key":"test-token-key-0123456789abcdef0","client_id":"\ufeff 123-abc.apps.googleusercontent.com \ufeff","client_secret":"\ufeffpadded-secret\ufeff","admin_username":"\ufeffboss\ufeff","root_folder_id":"\ufeffroot-folder-id\ufeff","primary_download_account":"\ufeffUser@Example.com\ufeff","backend_url":"\ufeffhttps://api.example.com\ufeff","redirect_uri":"\ufeffhttps://example.com/cb\ufeff"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AdminUsername(); got != "boss" {
		t.Errorf("AdminUsername = %q, want boss", got)
	}
	if got := cfg.ClientID(); got != "123-abc.apps.googleusercontent.com" {
		t.Errorf("ClientID = %q, want FEFF-trimmed", got)
	}
	if got := cfg.RootFolderID(); got != "root-folder-id" {
		t.Errorf("RootFolderID = %q, want FEFF-trimmed", got)
	}
	if got := cfg.PrimaryDownloadAccount(); got != "user@example.com" {
		t.Errorf("PrimaryDownloadAccount = %q, want user@example.com", got)
	}
	if got := cfg.BackendURL(); got != "https://api.example.com" {
		t.Errorf("BackendURL = %q, want FEFF-trimmed canonical", got)
	}
	if got := cfg.RedirectURI(); got != "https://example.com/cb" {
		t.Errorf("RedirectURI = %q, want FEFF-trimmed canonical", got)
	}
	// Secrets keep their FEFF: it is part of the value.
	if got := cfg.SecretKey(); got != "\uFEFFtest-secret-key-0123456789abcdef\uFEFF" {
		t.Errorf("SecretKey = %q, want verbatim", got)
	}
	if got := cfg.ClientSecret(); got != "\uFEFFpadded-secret\uFEFF" {
		t.Errorf("ClientSecret = %q, want verbatim", got)
	}
}

// Round 27: internal FEFF cannot be trimmed away, so the loader
// repairs it loudly (reset/clear/placeholder) instead of
// installing an identifier no validator or UI can reproduce.
func TestInternalFEFFRepairedAtLoad(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","client_id":"a\ufeffb.apps.googleusercontent.com","admin_username":"bo\ufeffss","root_folder_id":"root\ufefffolder","primary_download_account":"us\ufeffer@example.com","backend_url":"https://api\ufeff.example.com"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AdminUsername(); got != "admin" {
		t.Errorf("AdminUsername = %q, want reset to admin", got)
	}
	if got := cfg.ClientID(); got != "" {
		t.Errorf("ClientID = %q, want cleared", got)
	}
	if got := cfg.RootFolderID(); got != "YOUR_SHARED_ROOT_FOLDER_ID_HERE" {
		t.Errorf("RootFolderID = %q, want placeholder", got)
	}
	if got := cfg.PrimaryDownloadAccount(); got != "" {
		t.Errorf("PrimaryDownloadAccount = %q, want cleared", got)
	}
	if got := cfg.BackendURL(); got != "" {
		t.Errorf("BackendURL = %q, want cleared", got)
	}
}
