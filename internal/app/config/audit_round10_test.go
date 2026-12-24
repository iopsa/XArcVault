package config

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// Round 10 #2 (config half): a huge MAX_UPLOAD_BYTES is clamped to
// the effectively-unlimited ceiling instead of being stored raw,
// where downstream +slack additions would overflow negative.
func TestMaxUploadBytesHugeClamped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oauth_config.json")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASE_DIR", dir)
	t.Setenv("MAX_UPLOAD_BYTES", fmt.Sprint(int64(math.MaxInt64)))
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.MaxUploadBytes(); got != MaxUploadBytesLimit {
		t.Fatalf("MaxUploadBytes = %d, want clamped %d", got, MaxUploadBytesLimit)
	}
	// The router's +1 MiB multipart slack lands exactly on
	// MaxInt64, never past it.
	if got := cfg.MaxUploadBytes() + (1 << 20); got != math.MaxInt64 {
		t.Fatalf("MaxUploadBytes+1MiB = %d, want MaxInt64 (no overflow)", got)
	}
	// An ordinary value is stored verbatim.
	t.Setenv("MAX_UPLOAD_BYTES", "123456789")
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.MaxUploadBytes(); got != 123456789 {
		t.Fatalf("MaxUploadBytes = %d, want 123456789 verbatim", got)
	}
}

// Round 10 #4: a config named ".drivestash" (any case) inside the
// credentials directory maps both instance locks to the same file.
// The collision is detected so the server acquires it once; that
// single held lock still excludes a second credentials-lock or
// instance-lock acquisition, and releasing it frees both.
func TestInstanceCredentialsLockCollision(t *testing.T) {
	credDir := filepath.Join(t.TempDir(), "credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".drivestash", ".DRIVESTASH", ".Drivestash"} {
		collide, err := InstanceAndCredentialsLocksCollide(filepath.Join(credDir, name), credDir)
		if err != nil || !collide {
			t.Fatalf("config %q in credentials dir: collide=%v err=%v, want true", name, collide, err)
		}
	}
	// Ordinary layouts do not collide.
	for _, tc := range [][2]string{
		{filepath.Join(credDir, "oauth_config.json"), credDir},
		{filepath.Join(filepath.Dir(credDir), ".drivestash"), credDir},
		{filepath.Join(credDir, ".drivestash.json"), credDir},
	} {
		collide, err := InstanceAndCredentialsLocksCollide(tc[0], tc[1])
		if err != nil || collide {
			t.Fatalf("config %q cred %q: collide=%v err=%v, want false", tc[0], tc[1], collide, err)
		}
	}

	// Single acquisition: hold the instance lock for the colliding
	// config; the credentials lock (same file) is already held by
	// it, so any other acquisition — either spelling — is refused,
	// and after release the credentials lock can be taken.
	cfgPath := filepath.Join(credDir, ".drivestash")
	lock, err := AcquireInstanceLock(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireCredentialsLock(credDir); !errors.Is(err, ErrInstanceLocked) {
		t.Fatalf("credentials lock while colliding instance lock held = %v, want ErrInstanceLocked", err)
	}
	lock.Release()
	credLock, err := AcquireCredentialsLock(credDir)
	if err != nil {
		t.Fatalf("credentials lock after release: %v", err)
	}
	if _, err := AcquireInstanceLock(cfgPath); !errors.Is(err, ErrInstanceLocked) {
		t.Fatalf("instance lock while credentials lock held = %v, want ErrInstanceLocked", err)
	}
	credLock.Release()
}
