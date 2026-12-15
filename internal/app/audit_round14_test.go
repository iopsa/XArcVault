package app

import "testing"

// Round 14 #1: stale secret-temp cleanup judged the
// service-account temp shape by a literal ".json.tmp-" infix,
// so an atomic-write temp for a folded-suffix candidate
// ("sa.jſon", "sa.JSON") would be left behind with a private
// key in it. The candidate part is now judged by the shared
// folded definition.
func TestStaleSecretTempFoldedServiceAccountNames(t *testing.T) {
	credBases := []string{"oauth_tokens.json", "oauth_tokens.json.bak"}
	for _, name := range []string{
		".sa.json.tmp-abc123",
		".sa.JSON.tmp-abc123",
		".sa.j\u017fon.tmp-abc123",
		".\u017f.json.tmp-abc123",
		".oauth_tokens.json.tmp-abc123",
	} {
		if !isStaleSecretTempName(name, credBases, true) {
			t.Errorf("isStaleSecretTempName(%q, cred) = false, want true", name)
		}
	}
	for _, name := range []string{
		".sa.txt.tmp-abc123",
		".sa.json.tmp-abc_123", // non-alphanumeric random suffix
		".sa.j\u017fon.tmp-",   // empty random suffix
		"sa.j\u017fon.tmp-abc123",
		".oauth_tokens.j\u017fon.tmp-abc123", // token store is written under its exact name only
	} {
		if isStaleSecretTempName(name, credBases, true) {
			t.Errorf("isStaleSecretTempName(%q, cred) = true, want false", name)
		}
	}
	// Outside the credentials dir the SA-temp shape is not ours.
	if isStaleSecretTempName(".sa.j\u017fon.tmp-abc123", []string{"oauth_config.json"}, false) {
		t.Error("isStaleSecretTempName(sa variant temp, config dir) = true, want false")
	}
}
