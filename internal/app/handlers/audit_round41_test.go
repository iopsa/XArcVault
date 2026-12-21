package handlers

import (
	"os"
	"strings"
	"testing"
	"time"
)

// Round 41 M1: union accounts enumeration only
// partially probed price verifyFirst at density 1 for
// the unprobed fraction, not the biased global density.
func TestRound41VerifyUnprobedPricing(t *testing.T) {
	biased := deletePhaseEstimateForDensityCross(
		0, 5000, 12, 12, 1, 0.001, 0, 0, 0)
	unprobed := deletePhaseEstimateForDensityCrossVerify(
		0, 5000, 12, 12, 1, 0.001, 0, 0, 11, 0)
	if unprobed.verifyFirst < 11*5000 {
		t.Fatalf("verifyFirst=%d, want >= %d (11 unprobed union accounts at density 1)",
			unprobed.verifyFirst, 11*5000)
	}
	if unprobed.verifyFirst < biased.verifyFirst*5 {
		t.Fatalf("unprobed verifyFirst=%d not >> biased %d",
			unprobed.verifyFirst, biased.verifyFirst)
	}
	if unprobed.verifyUnprobed != 11 {
		t.Fatalf("verifyUnprobed=%v, want 11", unprobed.verifyUnprobed)
	}
	// Fractional: half of one account unprobed prices
	// between the two extremes; clamped to union size.
	half := deletePhaseEstimateForDensityCrossVerify(
		0, 5000, 12, 2, 1, 0.001, 0, 0, 0.5, 0)
	full := deletePhaseEstimateForDensityCrossVerify(
		0, 5000, 12, 2, 1, 0.001, 0, 0, 1, 0)
	none := deletePhaseEstimateForDensityCross(
		0, 5000, 12, 2, 1, 0.001, 0, 0, 0)
	if !(none.verifyFirst < half.verifyFirst &&
		half.verifyFirst < full.verifyFirst) {
		t.Fatalf("fraction pricing not monotonic: none=%d half=%d full=%d",
			none.verifyFirst, half.verifyFirst, full.verifyFirst)
	}
	clamped := deletePhaseEstimateForDensityCrossVerify(
		0, 100, 12, 2, 1, 0.001, 0, 0, 99, 0)
	if clamped.verifyUnprobed != 2 {
		t.Fatalf("clamped verifyUnprobed=%v, want 2", clamped.verifyUnprobed)
	}
	// Gate wiring: first gate fires on verifyUnprobed>0
	// and excludes the not-yet-kept proof term.
	src, err := os.ReadFile("files_ops.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"verifyUnprobed > 0",
		"phaseEst.est-proofModel > time.Until(overallDeadline)",
		"len(unknownOwnerIDs),",
	} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("files_ops.go missing %q", want)
		}
	}
}

// Round 41 M2: verdicts crossing cannotSeeCacheTTL
// before the pre-folder passes price the reverify-all
// + cross-check fallback extra, even at depth 1;
// folder-only trees (no pre-folder passes) pay none.
func TestRound41PreFolderExpiryPricing(t *testing.T) {
	// Seed alone past the TTL, files present, depth 1:
	// the old term charged 0 here.
	expired := deletePhaseEstimateForDensity(
		100, 5000, 12, 2, 1, 0.01, 11*time.Minute)
	if expired.preFolderExpiryCalls == 0 {
		t.Fatal("preFolderExpiryCalls=0 past TTL before pre-folder, want priced")
	}
	if expired.expiryCalls < expired.preFolderExpiryCalls {
		t.Fatalf("expiryCalls=%d < preFolderExpiryCalls=%d",
			expired.expiryCalls, expired.preFolderExpiryCalls)
	}
	// Fresh verdicts, small tree: no expiry.
	fresh := deletePhaseEstimateForDensity(
		10, 100, 12, 2, 1, 0.01, 0)
	if fresh.preFolderExpiryCalls != 0 {
		t.Fatalf("fresh preFolderExpiryCalls=%d, want 0",
			fresh.preFolderExpiryCalls)
	}
	// Folder-only tree skips both pre-folder passes.
	folderOnly := deletePhaseEstimateForDensity(
		0, 5000, 12, 2, 1, 0.01, 11*time.Minute)
	if folderOnly.preFolderExpiryCalls != 0 {
		t.Fatalf("folder-only preFolderExpiryCalls=%d, want 0",
			folderOnly.preFolderExpiryCalls)
	}
	// Crossing during the file phase (seed fresh, many
	// files at density) also prices it.
	crossing := deletePhaseEstimateForDensity(
		9000, 5000, 12, 2, 1, 0.5, 9*time.Minute)
	if crossing.preFolderExpiryCalls == 0 {
		t.Fatal("crossing preFolderExpiryCalls=0, want priced")
	}
	// Depth-1 shallow round-40 shape still pays no
	// expiry when verdicts stay fresh.
	shallow := deletePhaseEstimateForDensity(0, 5000, 12, 12, 1, 1, 0)
	if shallow.expiryCalls != 0 {
		t.Fatalf("depth-1 fresh expiryCalls=%d, want 0", shallow.expiryCalls)
	}
}

// Round 41 M3: the aged shrink re-checks after the
// parent fetch, splitting the sub-batch there.
func TestRound41ShrinkAfterParentFetch(t *testing.T) {
	cfg := testConfig(t)
	_ = cfg
	cache := newCannotSeeCache()
	ids := []string{"a", "b", "c"}
	if got := shrinkBatchForAged(cache, ids, 128, 12); got != 128 {
		t.Fatalf("no aged verdicts: shrink=%d, want 128", got)
	}
	src, err := os.ReadFile("files_ops.go")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	fetch := strings.Index(body, "parentsByID, perr := fetchFolderParentsCache")
	recheck := strings.Index(body, "Round 41 M3: verdicts can age past")
	if fetch < 0 || recheck < 0 || recheck < fetch {
		t.Fatal("aged re-check is not after fetchFolderParentsCache")
	}
	if !strings.Contains(body, "shrinkBatchForAged(cache, folderIDs, j, pool.Size())") {
		t.Fatal("post-fetch shrink does not split via shrinkBatchForAged")
	}
}

// Round 41 lows: actual-elapsed seed, last-level pace
// latency wiring.
func TestRound41SeedAndPace(t *testing.T) {
	// Actual slower than model: seed grows by the excess.
	slow := actualVerdictAgeSeed(120*time.Second, 3200)
	// model paid = 3200*250ms/32 = 25s; seed = 95s.
	if slow != 95*time.Second {
		t.Fatalf("slow seed=%v, want 95s", slow)
	}
	// Actual faster than model: seed shrinks, floor 0.
	if got := actualVerdictAgeSeed(10*time.Second, 3200); got != 0 {
		t.Fatalf("fast seed=%v, want 0 floor", got)
	}
	src, err := os.ReadFile("files_ops.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"actualVerdictAgeSeed(time.Since(enumStart), phaseEst.verifyFirst/2+phaseEst.proofCalls+phaseEst.crossFirst)",
		"lastLevelLatency",
		"listCounter.okSnapshot()",
	} {
		if !strings.Contains(string(src), want) {
			t.Fatalf("files_ops.go missing %q", want)
		}
	}
	if strings.Contains(string(src), "counter.measuredLatency(), 1") {
		t.Fatal("depth pace still uses whole-enumeration mean latency")
	}
}
