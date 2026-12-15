package config

import (
	"strings"
	"testing"
)

// Round 26 (Low): root_folder_id and client_id were stored verbatim
// at load, unlike the settings/OAuth write paths (which trim) and
// primary_download_account (trim + lowercase). A hand-edited
// " <root-id> " never matched a Drive folder and a padded client_id
// was sent to Google verbatim while backup export refused it. The
// loader now trims the non-secret identifier fields
// (admin_username, client_id, root_folder_id) with a warning, like
// the URL canonicalizer and primary normalization beside it.
// Secrets are never trimmed.
func TestPaddedIdentifiersTrimmedAtLoad(t *testing.T) {
	path := writeConfig(t, `{"secret_key":" test-secret-key-0123456789abcdef ","token_encryption_key":" test-token-key-0123456789abcdef0 ","client_id":" 123-abc.apps.googleusercontent.com ","client_secret":" padded-secret ","totp_secret":" padded-totp ","admin_username":" boss ","root_folder_id":"\troot-folder-id\n"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.RootFolderID(); got != "root-folder-id" {
		t.Errorf("RootFolderID = %q, want trimmed root-folder-id", got)
	}
	if got := cfg.ClientID(); got != "123-abc.apps.googleusercontent.com" {
		t.Errorf("ClientID = %q, want trimmed", got)
	}
	if got := cfg.AdminUsername(); got != "boss" {
		t.Errorf("AdminUsername = %q, want trimmed boss (not reset to admin)", got)
	}
	warnings := strings.Join(cfg.Warnings(), "\n")
	for _, field := range []string{"admin_username", "client_id", "root_folder_id"} {
		if !strings.Contains(warnings, field+" had surrounding whitespace; trimming it") {
			t.Errorf("warnings %q lack the %s trim warning", warnings, field)
		}
	}
	// Secrets keep their whitespace: it is part of the value.
	if got := cfg.SecretKey(); got != " test-secret-key-0123456789abcdef " {
		t.Errorf("SecretKey = %q, want verbatim (untrimmed)", got)
	}
	if got := cfg.TokenKey(); got != " test-token-key-0123456789abcdef0 " {
		t.Errorf("TokenKey = %q, want verbatim (untrimmed)", got)
	}
	if got := cfg.ClientSecret(); got != " padded-secret " {
		t.Errorf("ClientSecret = %q, want verbatim (untrimmed)", got)
	}
	if got := cfg.TOTPSecret(); got != " padded-totp " {
		t.Errorf("TOTPSecret = %q, want verbatim (untrimmed)", got)
	}
}

// Round 26: whitespace-only values keep their previous repairs —
// root falls back to the placeholder, username resets to "admin",
// client_id clears — now via the trimmed value.
func TestWhitespaceOnlyIdentifiersAtLoad(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","client_id":"   ","admin_username":"  ","root_folder_id":" \t "}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.RootFolderID(); got != "YOUR_SHARED_ROOT_FOLDER_ID_HERE" {
		t.Errorf("RootFolderID = %q, want placeholder", got)
	}
	if got := cfg.AdminUsername(); got != "admin" {
		t.Errorf("AdminUsername = %q, want reset to admin", got)
	}
	if got := cfg.ClientID(); got != "" {
		t.Errorf("ClientID = %q, want cleared", got)
	}
	warnings := strings.Join(cfg.Warnings(), "\n")
	if !strings.Contains(warnings, "root_folder_id is empty; using the placeholder") {
		t.Errorf("warnings %q lack the placeholder warning", warnings)
	}
}

// Round 26: trimming must not rescue a username with internal
// whitespace — it is still unusable and resets, as before.
func TestInternalSpaceUsernameStillResetAtLoad(t *testing.T) {
	path := writeConfig(t, `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","admin_username":" bo ss ","root_folder_id":"abc"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AdminUsername(); got != "admin" {
		t.Errorf("AdminUsername = %q, want reset to admin", got)
	}
}
