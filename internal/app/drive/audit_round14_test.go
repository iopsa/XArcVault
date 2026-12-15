package drive

import "testing"

// Round 14 #1: one folded candidate definition for every
// service-account scanner, and an ASCII-only canonical suffix
// for install/export. "sa.jſon" (long s folds to s) is a
// candidate everywhere — never invisible — but does not carry
// the canonical ASCII ".json" suffix.
func TestServiceAccountCandidateFilenameFolding(t *testing.T) {
	candidates := []string{
		"sa.json", "sa.JSON", "sa.Json",
		"sa.j\u017fon", "sa.J\u017fON", // non-ASCII suffix variant
		"\u017f.json", "sa-\u017f.json", // non-ASCII stem, ASCII suffix
		"caf\u00e9.json", "cafe\u0301.json", // NFC / NFD stems
	}
	for _, name := range candidates {
		if !IsServiceAccountCandidateFilename(name) {
			t.Errorf("IsServiceAccountCandidateFilename(%q) = false, want true", name)
		}
	}
	notCandidates := []string{
		"oauth_tokens.json", "OAuth_Tokens.JSON",
		"oauth_token\u017f.json", // token-store slot, stem variant
		"oauth_tokens.j\u017fon", // token-store slot, suffix variant
		"sa.txt", "sa.json.bak", "sa", ".json.tmp-abc",
		"sa.\uff4a\uff53\uff4f\uff4e", // fullwidth ｊｓｏｎ does not fold to json
	}
	for _, name := range notCandidates {
		if IsServiceAccountCandidateFilename(name) {
			t.Errorf("IsServiceAccountCandidateFilename(%q) = true, want false", name)
		}
	}

	ascii := []string{"sa.json", "sa.JSON", "sa.Json", "\u017f.json", "sa-\u017f.json"}
	for _, name := range ascii {
		if !HasASCIIJSONSuffix(name) {
			t.Errorf("HasASCIIJSONSuffix(%q) = false, want true", name)
		}
	}
	nonASCII := []string{"sa.j\u017fon", "sa.J\u017fON", "sa.txt", "sa", "json", "sa.json "}
	for _, name := range nonASCII {
		if HasASCIIJSONSuffix(name) {
			t.Errorf("HasASCIIJSONSuffix(%q) = true, want false", name)
		}
	}
}
