package handlers

import (
	"errors"
	"testing"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
)

// Parallel uploads must not overcommit the staging disk: each
// upload's promise counts against the others, for declared lengths
// up front and for chunked growth alike.
func TestDiskStagingReservationAccounting(t *testing.T) {
	orig := diskSpaceFn
	defer func() { diskSpaceFn = orig }()
	// 10 MiB free of 20 MiB total; headroom is 5% of
	// total = 1 MiB (round 36).
	diskSpaceFn = func(string) (int64, int64, error) { return 10 << 20, 20 << 20, nil }
	dir := t.TempDir()

	// Declared: first upload promises 8 MiB, a second declared
	// 8 MiB must be refused up front instead of both staging
	// until the disk fills.
	a := newDiskStagingReservation(dir)
	defer a.release()
	if err := a.reserveInitial(8 << 20); err != nil {
		t.Fatalf("first declared reservation: %v", err)
	}
	b := newDiskStagingReservation(dir)
	defer b.release()
	if err := b.reserveInitial(8 << 20); !errors.Is(err, errDiskFull) {
		t.Fatalf("second declared reservation err = %v, want errDiskFull", err)
	}
	// Within its promise, a stages without new checks.
	if err := a.grow(4 << 20); err != nil {
		t.Fatalf("grow within promise: %v", err)
	}
	// Chunked growth by b: a has staged 4 of its promised 8 MiB,
	// so 4 MiB is promised-but-unwritten. Free 10 - unwritten 4 -
	// margin 1 leaves room for a small promise but not a large one.
	if err := a.grow(8 << 20); err != nil {
		t.Fatalf("grow to promise: %v", err)
	}
	if err := b.grow(6 << 20); !errors.Is(err, errDiskFull) {
		t.Fatalf("chunked grow past shared free err = %v, want errDiskFull", err)
	}
	if err := b.grow(4 << 20); err != nil {
		t.Fatalf("chunked grow within shared free: %v", err)
	}
	// Releasing a frees its unwritten promise for b.
	a.release()
	if err := b.grow(8 << 20); err != nil {
		t.Fatalf("grow after release: %v", err)
	}
	// A different staging directory is accounted separately.
	c := newDiskStagingReservation(t.TempDir())
	defer c.release()
	if err := c.reserveInitial(8 << 20); err != nil {
		t.Fatalf("other-dir reservation: %v", err)
	}
}

// Owner emails are matched/displayed case-insensitively: Drive may
// report different casing than the pooled account email.
func TestOwnerEmailCaseInsensitive(t *testing.T) {
	item := toFileItem(&gdrive.File{
		Id:       "file1",
		Name:     "f",
		MimeType: "text/plain",
		Owners:   []*gdrive.User{{EmailAddress: "  Alice@Example.COM "}},
	})
	if item.Owner == nil || *item.Owner != "alice@example.com" {
		t.Fatalf("listing owner = %v, want alice@example.com", item.Owner)
	}
	found := &drive.Found{
		Email: "alice@example.com",
		File: &gdrive.File{
			Owners: []*gdrive.User{{EmailAddress: "Alice@Example.com"}},
		},
	}
	if !isOwnerResult(found, "file1", nil) {
		t.Fatal("owner result must match case-insensitively")
	}
	found.Email = "bob@example.com"
	if isOwnerResult(found, "file1", nil) {
		t.Fatal("non-owner must not match")
	}
}
