package app

import (
	"os"
	"strings"
	"testing"
)

// Round 42 low: parseCLI never echoes an unknown
// argument to stderr (it may be a pasted password),
// and the set-password length message says bytes.
func TestRound42ParseCLIRedactsUnknownArg(t *testing.T) {
	secret := "hunter2hunter2secret"
	for _, args := range [][]string{
		{secret},
		{"--help", secret},
		{"-h", secret},
		{"--version", secret},
	} {
		_, _, err := parseCLI(args)
		if err == nil {
			t.Fatalf("parseCLI(%q) no error", args)
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("parseCLI(%q) echoes argument: %v", args, err)
		}
	}
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "at most 72 bytes") ||
		strings.Contains(string(src), "12-72 characters") {
		t.Fatal("set-password message must say 72 bytes")
	}
}
