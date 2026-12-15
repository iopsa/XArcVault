package crypto

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func signClaims(t *testing.T, secret string, claims jwt.MapClaims) string {
	t.Helper()
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestVerifyClaimTypingFailClosed(t *testing.T) {
	secret := "test-secret"
	good := signClaims(t, secret, jwt.MapClaims{"sub": "admin", "sv": 3})
	claims, err := Verify(secret, good)
	if err != nil || claims.Sub != "admin" || claims.SessionVersion != 3 {
		t.Fatalf("valid token rejected: %+v %v", claims, err)
	}
	for name, mc := range map[string]jwt.MapClaims{
		"sub number":      {"sub": 42},
		"sub missing":     {"sv": 0},
		"sub empty":       {"sub": ""},
		"scope number":    {"sub": "admin", "scope": 1},
		"scope unknown":   {"sub": "admin", "scope": "admin"},
		"fileId number":   {"sub": "admin", "scope": "download", "fileId": 7},
		"download no fid": {"sub": "admin", "scope": "download"},
		"sv string":       {"sub": "admin", "sv": "0"},
		"sv fractional":   {"sub": "admin", "sv": 0.5},
		"sv negative":     {"sub": "admin", "sv": -1},
		"sv bool":         {"sub": "admin", "sv": true},
	} {
		if _, err := Verify(secret, signClaims(t, secret, mc)); err == nil {
			t.Errorf("%s: type-confused token accepted", name)
		}
	}
}

func TestBcryptCostValidation(t *testing.T) {
	hash, err := HashPassword("hunter2-hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if cost, ok := BcryptCost(hash); !ok || cost != 10 {
		t.Fatalf("own hash: cost=%d ok=%v", cost, ok)
	}
	for _, bad := range []string{
		"", "h", "plaintext",
		"$2a$31$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J0J0J0",
		"$2a$10$tooshort",
		"$1a$10$abcdefghijklmnopqrstuuVZp6FqJ0J0J0J0J0J0J0J0J0J0J0J0J0",
	} {
		if cost, ok := BcryptCost(bad); ok && cost >= 4 && cost <= 16 {
			t.Errorf("bad hash %q accepted with cost %d", bad, cost)
		}
	}
	if CompareHashPassword("not-a-hash", "hunter2-hunter2") {
		t.Fatal("malformed hash matched")
	}
	if CompareHashPassword(hash, "wrong-password") {
		t.Fatal("wrong password matched")
	}
	if !CompareHashPassword(hash, "hunter2-hunter2") {
		t.Fatal("correct password rejected")
	}
}
