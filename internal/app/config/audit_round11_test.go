package config

import (
	"os"
	"path/filepath"
	"testing"
)

// sameDirIdentity reports whether two directory spellings are the
// same physical directory on this filesystem — the ground truth
// the collision check must agree with, whatever the filesystem's
// case/normalization rules are.
func sameDirIdentity(a, b string) bool {
	ai, aerr := os.Stat(a)
	bi, berr := os.Stat(b)
	return aerr == nil && berr == nil && os.SameFile(ai, bi)
}

// Round 11 #2: the instance/credentials lock collision must be
// judged by file identity, not path-string equality. Canonical
// paths preserve the directory spelling, so on a case-insensitive
// or normalization-insensitive filesystem the same credentials
// directory spelled differently (config in "/Data/Credentials",
// CREDENTIALS_DIR "/data/credentials") produced two strings for
// one lock file and the server self-contended at startup. On
// Linux those spellings are different directories and must keep
// reporting no collision.
func TestLockPathsCollideByFileIdentity(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "credentials")
	otherDir := filepath.Join(root, "other")
	for _, dir := range []string{realDir, otherDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Same parent directory under a different spelling (symlink
	// alias here, standing in for a case/normalization variant
	// on filesystems where those alias): collide even though
	// neither lock file exists yet and the strings differ.
	aliasDir := filepath.Join(root, "credentials-alias")
	if err := os.Symlink(realDir, aliasDir); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	collide, err := lockPathsCollide(
		filepath.Join(aliasDir, ".drivestash.lock"),
		filepath.Join(realDir, ".drivestash.lock"))
	if err != nil || !collide {
		t.Fatalf("same directory, different spelling: collide=%v err=%v, want true", collide, err)
	}

	// Same directory but different lock base names: no collision.
	collide, err = lockPathsCollide(
		filepath.Join(realDir, "oauth_config.json.lock"),
		filepath.Join(realDir, ".drivestash.lock"))
	if err != nil || collide {
		t.Fatalf("same directory, different lock names: collide=%v err=%v, want false", collide, err)
	}

	// Different directories, same lock base name: no collision.
	collide, err = lockPathsCollide(
		filepath.Join(otherDir, ".drivestash.lock"),
		filepath.Join(realDir, ".drivestash.lock"))
	if err != nil || collide {
		t.Fatalf("different directories: collide=%v err=%v, want false", collide, err)
	}

	// Neither parent exists yet: nothing can be the same file,
	// and that is not an error.
	collide, err = lockPathsCollide(
		filepath.Join(root, "missing-a", ".drivestash.lock"),
		filepath.Join(root, "missing-b", ".drivestash.lock"))
	if err != nil || collide {
		t.Fatalf("missing directories: collide=%v err=%v, want false", collide, err)
	}

	// Hard-linked lock files in different directories are one
	// file however they are named: collide by lock identity.
	instanceLock := filepath.Join(otherDir, "instance.lock")
	credLock := filepath.Join(realDir, ".drivestash.lock")
	if err := os.WriteFile(instanceLock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(instanceLock, credLock); err != nil {
		t.Skipf("hard link unsupported: %v", err)
	}
	collide, err = lockPathsCollide(instanceLock, credLock)
	if err != nil || !collide {
		t.Fatalf("hard-linked lock files: collide=%v err=%v, want true", collide, err)
	}
}

// Round 11 #2 (spelling variants): case-variant and
// normalization-variant directory spellings collide exactly when
// the filesystem treats them as one directory — true on default
// APFS/NTFS, false on Linux, where they are distinct directories
// that must not share a lock.
func TestLockPathsCollideSpellingVariantsFollowFilesystem(t *testing.T) {
	root := t.TempDir()
	variants := [][2]string{
		// Letter-case variant.
		{filepath.Join(root, "Credentials"), filepath.Join(root, "credentials")},
		// Unicode normalization variant: composed é vs e +
		// combining acute.
		{filepath.Join(root, "café"), filepath.Join(root, "cafe\u0301")},
	}
	for _, pair := range variants {
		for _, dir := range pair {
			if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
				t.Fatal(err)
			}
		}
		want := sameDirIdentity(pair[0], pair[1])
		collide, err := lockPathsCollide(
			filepath.Join(pair[0], ".drivestash.lock"),
			filepath.Join(pair[1], ".drivestash.lock"))
		if err != nil || collide != want {
			t.Fatalf("dirs %q / %q (same identity=%v): collide=%v err=%v, want %v",
				pair[0], pair[1], want, collide, err, want)
		}
	}
}

// Round 11 #2 (end to end): a config named .drivestash reached
// through a case-variant spelling of the credentials directory
// collides exactly when that spelling is the same directory; a
// config in a genuinely different directory never does.
func TestInstanceCredentialsLockCollisionDirSpellingVariant(t *testing.T) {
	root := t.TempDir()
	credDir := filepath.Join(root, "Credentials")
	if err := os.MkdirAll(credDir, 0o700); err != nil {
		t.Fatal(err)
	}
	variantDir := filepath.Join(root, "credentials")
	want := sameDirIdentity(credDir, variantDir)
	collide, err := InstanceAndCredentialsLocksCollide(
		filepath.Join(variantDir, ".drivestash"), credDir)
	if err != nil || collide != want {
		t.Fatalf("config via case-variant dir (same identity=%v): collide=%v err=%v, want %v",
			want, collide, err, want)
	}

	// The exact-spelling collision from round 10 still holds, and
	// a .drivestash config elsewhere does not collide.
	collide, err = InstanceAndCredentialsLocksCollide(
		filepath.Join(credDir, ".drivestash"), credDir)
	if err != nil || !collide {
		t.Fatalf("config in credentials dir: collide=%v err=%v, want true", collide, err)
	}
	collide, err = InstanceAndCredentialsLocksCollide(
		filepath.Join(root, ".drivestash"), credDir)
	if err != nil || collide {
		t.Fatalf("config outside credentials dir: collide=%v err=%v, want false", collide, err)
	}
}
