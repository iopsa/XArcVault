package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"syscall"
	"testing"

	gdrive "google.golang.org/api/drive/v3"
)

// Round 14 low: eviction is conditional on the entry generation
// the evicting request read, so a stale deleter cannot remove a
// fresher re-resolution stored under the same key.
func TestShortcutCacheEvictIsGenerationConditional(t *testing.T) {
	clearShortcutCache()
	defer clearShortcutCache()
	key := shortcutCacheKey{root: "abc", id: "short1"}
	file := &gdrive.File{Id: "target1", Name: "real.txt"}

	shortcutCachePut(key, "target1", file)
	stale, ok := shortcutCacheGet(key)
	if !ok {
		t.Fatal("entry missing after put")
	}
	// A concurrent request re-resolves and stores a fresher entry.
	shortcutCachePut(key, "target1", file)
	fresh, ok := shortcutCacheGet(key)
	if !ok {
		t.Fatal("entry missing after re-put")
	}
	if fresh.gen == stale.gen {
		t.Fatal("re-put did not advance the generation")
	}
	// The stale reader's eviction must not remove the fresh entry.
	shortcutCacheEvict(key, stale.gen)
	if _, ok := shortcutCacheGet(key); !ok {
		t.Fatal("stale eviction removed the fresher entry")
	}
	// Gen 0 (no hit read) never matches.
	shortcutCacheEvict(key, 0)
	if _, ok := shortcutCacheGet(key); !ok {
		t.Fatal("gen-0 eviction removed the entry")
	}
	// The current generation still evicts, order included.
	shortcutCacheEvict(key, fresh.gen)
	if _, ok := shortcutCacheGet(key); ok {
		t.Fatal("current-generation eviction did not remove the entry")
	}
	shortcutCache.Lock()
	orderLen := len(shortcutCache.order)
	shortcutCache.Unlock()
	if orderLen != 0 {
		t.Fatalf("order holds %d keys after eviction, want 0", orderLen)
	}
	// Generations stay monotonic across a clear, so a pre-clear
	// stale gen cannot alias a post-clear entry.
	shortcutCachePut(key, "target1", file)
	beforeClear, _ := shortcutCacheGet(key)
	clearShortcutCache()
	shortcutCachePut(key, "target1", file)
	afterClear, _ := shortcutCacheGet(key)
	if afterClear.gen == beforeClear.gen {
		t.Fatal("generation aliased across clearShortcutCache")
	}
	shortcutCacheEvict(key, beforeClear.gen)
	if _, ok := shortcutCacheGet(key); !ok {
		t.Fatal("pre-clear stale eviction removed the post-clear entry")
	}
}

// Round 14 low: only a genuine upstream short body evicts; a
// client disconnect / abandoned seek / idle stall does not.
func TestGenuineShortBodyClassification(t *testing.T) {
	cases := []struct {
		name       string
		copied     int64
		expected   int64
		err        error
		clientGone bool
		want       bool
	}{
		{"clean EOF short", 5, 10, nil, false, true},
		{"unexpected EOF short", 5, 10, io.ErrUnexpectedEOF, false, true},
		{"wrapped unexpected EOF short", 5, 10, fmt.Errorf("read: %w", io.ErrUnexpectedEOF), false, true},
		{"full body", 10, 10, nil, false, false},
		{"unknown length", 5, -1, nil, false, false},
		{"client disconnect write error", 5, 10, syscall.EPIPE, true, false},
		{"abandoned seek ctx cancel", 5, 10, context.Canceled, true, false},
		{"short but client gone", 5, 10, io.ErrUnexpectedEOF, true, false},
		{"idle stall", 5, 10, errIdleTimeout, false, false},
		{"upstream reset", 5, 10, errors.New("connection reset by peer"), false, false},
		{"short write", 5, 10, io.ErrShortWrite, false, false},
	}
	for _, tc := range cases {
		if got := genuineShortBody(tc.copied, tc.expected, tc.err, tc.clientGone); got != tc.want {
			t.Errorf("%s: genuineShortBody(%d, %d, %v, %v) = %v, want %v",
				tc.name, tc.copied, tc.expected, tc.err, tc.clientGone, got, tc.want)
		}
	}
}
