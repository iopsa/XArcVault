package handlers

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/drive"
)

// Round 40 M1: non-union accounts enumeration never
// probed on subfolders price crossFirst at density 1,
// not at the biased top+owner sample; unknown-owner
// proof GETs are priced (low) but never in remainingWork.
func TestRound40UnprobedCrossFirstAndProofPricing(t *testing.T) {
	biased := deletePhaseEstimateForDensity(0, 5000, 12, 2, 1, 0.001, 0)
	unprobed := deletePhaseEstimateForDensityCross(0, 5000, 12, 2, 1, 0.001, 10, 0, 0)
	if unprobed.crossFirst < 10*5000 {
		t.Fatalf("crossFirst=%d, want >= %d (10 unprobed accounts at density 1)",
			unprobed.crossFirst, 10*5000)
	}
	if unprobed.crossFirst < biased.crossFirst*5 {
		t.Fatalf("unprobed crossFirst=%d not >> biased %d",
			unprobed.crossFirst, biased.crossFirst)
	}
	if unprobed.crossUnprobed != 10 {
		t.Fatalf("crossUnprobed=%v, want 10", unprobed.crossUnprobed)
	}
	// Clamped to the non-union count.
	clamped := deletePhaseEstimateForDensityCross(0, 100, 12, 2, 1, 0.001, 99, 0, 0)
	if clamped.crossUnprobed != 10 {
		t.Fatalf("clamped crossUnprobed=%v, want 10", clamped.crossUnprobed)
	}
	// Proof pricing: calls and est grow, remaining work
	// (proof already paid by the second gate) does not.
	noProof := deletePhaseEstimateForDensityCross(0, 500, 12, 2, 1, 0.001, 0, 0, 0)
	proof := deletePhaseEstimateForDensityCross(0, 500, 12, 2, 1, 0.001, 0, 1000, 0)
	if proof.calls-noProof.calls != 1000 || proof.proofCalls != 1000 {
		t.Fatalf("proof calls delta=%d proofCalls=%d, want 1000/1000",
			proof.calls-noProof.calls, proof.proofCalls)
	}
	if proof.est <= noProof.est {
		t.Fatal("proof work not priced into est")
	}
	if proof.remainingWork() != noProof.remainingWork() {
		t.Fatal("proof leaked into remainingWork (already paid at second gate)")
	}
	// probedCount distinguishes top-only from subfolder
	// coverage.
	cfg := testConfig(t)
	pool := drive.NewPool(cfg)
	fake := &fakeDeleteDrive{children: map[string][]map[string]interface{}{}, gone: map[string]bool{}}
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	cache := newCannotSeeCache()
	cache.noteBatchSuccess(svc, []string{"top"})
	if got := cache.probedCount(svc); got != 1 {
		t.Fatalf("probedCount=%d, want 1 (top only)", got)
	}
	cache.noteBatchSuccess(svc, []string{"s1", "s2", "s3"})
	if got := cache.probedCount(svc); got != 4 {
		t.Fatalf("probedCount=%d, want 4", got)
	}
}

// Round 40 M2: depth pace uses actual job waves /
// measured latency. A 156-folder level whose chunks
// union 12 accounts is 3 waves, not 1; reading it as 1
// wave tripled the inferred latency and false-aborted
// a fitting tree as too deep on every retry.
func TestRound40DepthPaceActualJobs(t *testing.T) {
	// Unit shape of the audit scenario: 6s wall, depth 63.
	if deletePaceTooDeep(63, 6*time.Second, 3, 1000*time.Second) {
		t.Fatal("3-wave level pace false-aborted a fitting tree")
	}
	if !deletePaceTooDeep(63, 6*time.Second, 1, 1000*time.Second) {
		t.Fatal("1-wave reading should be too deep in this scenario")
	}

	// Integration: chain to depth 63, a 156-folder level
	// at depth 64 with rotating owners (each chunk unions
	// 12 services), leaves at depth 65 trigger the pace
	// check with that level as the last completed one.
	children := map[string][]map[string]interface{}{}
	children["fold1"] = []map[string]interface{}{
		child("c1", drive.FolderMimeType, "a@example.com")}
	for i := 1; i < 63; i++ {
		children[fmt.Sprintf("c%d", i)] = []map[string]interface{}{
			child(fmt.Sprintf("c%d", i+1), drive.FolderMimeType, "a@example.com")}
	}
	var wide []map[string]interface{}
	for i := 0; i < 156; i++ {
		owner := fmt.Sprintf("owner%d@example.com", i%12)
		wide = append(wide, child(fmt.Sprintf("w%d", i), drive.FolderMimeType, owner))
		children[fmt.Sprintf("w%d", i)] = []map[string]interface{}{
			child(fmt.Sprintf("leaf%d", i), drive.FolderMimeType, owner)}
		children[fmt.Sprintf("leaf%d", i)] = []map[string]interface{}{}
	}
	children["c63"] = wide
	fake := &fakeDeleteDrive{children: children, gone: map[string]bool{},
		listDelay: 20 * time.Millisecond}
	topSvc := fake.service(t)
	var union []enumService
	for i := 0; i < 12; i++ {
		union = append(union, enumService{svc: fake.service(t)})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 16*time.Second)
	defer cancel()
	ctx, _ = withDeleteListCallCounter(ctx)
	nodes, err := enumerateDescendantsSvcCache(ctx, topSvc, "fold1", nil,
		func(id, owner string) []enumService {
			if owner == "a@example.com" || owner == "" {
				return []enumService{{svc: topSvc}}
			}
			return union
		}, newCannotSeeCache())
	if err != nil {
		t.Fatalf("enumeration err=%v, want success (pace must not false-abort)", err)
	}
	if len(nodes) != 375 {
		t.Fatalf("nodes=%d, want 375", len(nodes))
	}
}

// Round 40 M3: the second estimate seeds verdict age
// with enumElapsed only; the estimator adds the
// verify/cross-check model time itself, so seeding with
// elapsed-since-enum-start double-counted it.
func TestRound40VerdictAgeSeedNotDoubleCounted(t *testing.T) {
	base := deletePhaseEstimateForDensity(0, 2000, 12, 2, 1, 0.01, 10*time.Second)
	later := deletePhaseEstimateForDensity(0, 2000, 12, 2, 1, 0.01, 40*time.Second)
	if later.verdictAgeAtFolder-base.verdictAgeAtFolder != 30*time.Second {
		t.Fatalf("seed delta not preserved: %v vs %v",
			base.verdictAgeAtFolder, later.verdictAgeAtFolder)
	}
	src, err := os.ReadFile("files_ops.go")
	if err != nil {
		t.Fatal(err)
	}
	// Round 41 supersedes the seed spelling: actual
	// elapsed minus model-paid passes (still no
	// double-count, now also no model-time assumption).
	want := "actualVerdictAgeSeed(time.Since(enumStart), phaseEst.verifyFirst/2+phaseEst.proofCalls+phaseEst.crossFirst)"
	if !strings.Contains(string(src), want) {
		t.Fatal("second estimate does not seed from actual elapsed minus model-paid (M3 double-count)")
	}
}

// Round 40 M4: aged ids are individual parallel jobs in
// the final cross-check, and the estimator prices the
// final wall that way (not serial chunk fallback).
func TestRound40FinalAgedParallelJobs(t *testing.T) {
	est := deletePhaseEstimateForDensity(0, 5000, 12, 2, 1, 0.01, 0)
	if est.finalCrossEst >= 60*time.Second {
		t.Fatalf("finalCrossEst=%v, want well under the old ~624s serial model",
			est.finalCrossEst)
	}
	if est.reprobeCalls < 500 || est.reprobeCalls > 700 {
		t.Fatalf("reprobeCalls=%d, want ~600 aged jobs (0.01 x 12 x 5000)",
			est.reprobeCalls)
	}

	run := func(t *testing.T, outside bool) (string, error, time.Duration) {
		t.Helper()
		cfg := testConfig(t)
		pool := drive.NewPool(cfg)
		children := map[string][]map[string]interface{}{}
		var folderIDs []string
		allowed := map[string]bool{"fold1": true}
		for i := 0; i < 24; i++ {
			id := fmt.Sprintf("f%d", i)
			folderIDs = append(folderIDs, id)
			allowed[id] = true
			children[id] = []map[string]interface{}{}
		}
		if outside {
			// Outside child under the LAST fresh folder:
			// serial fallback would reach it ~24 calls in.
			children["f23"] = []map[string]interface{}{
				child("outside1", "text/plain", "a@example.com")}
		}
		folderIDs = append(folderIDs, "aged1")
		allowed["aged1"] = true
		children["aged1"] = []map[string]interface{}{}
		fake := &fakeDeleteDrive{children: children, gone: map[string]bool{},
			cannotSeeParents: map[string]bool{"aged1": true},
			listDelay:        25 * time.Millisecond}
		svc := fake.service(t)
		pool.SetClient("a@example.com", svc)
		cache := newCannotSeeCache()
		cache.noteCannotSee(svc, "aged1")
		cache.mu.Lock()
		cache.bySvc[svc]["aged1"] = time.Now().Add(-2 * time.Minute)
		cache.mu.Unlock()
		start := time.Now()
		got, err := crossCheckFoldersAllAccountsCacheFinal(
			context.Background(), pool, folderIDs, allowed, cache, true)
		return got, err, time.Since(start)
	}

	got, err, elapsed := run(t, true)
	if err != nil || got != "outside1" {
		t.Fatalf("outside=%q err=%v, want outside1 found", got, err)
	}
	if elapsed >= 300*time.Millisecond {
		t.Fatalf("final cross-check took %v, want parallel aged jobs (<300ms; serial fallback ~625ms)", elapsed)
	}
	got, err, elapsed = run(t, false)
	if err != nil || got != "" {
		t.Fatalf("outside=%q err=%v, want clean (aged cannot-see ignored)", got, err)
	}
	if elapsed >= 300*time.Millisecond {
		t.Fatalf("clean final cross-check took %v, want <300ms", elapsed)
	}

	// splitAgedFinal partition: aged out, fresh verdict
	// filtered, unknown/seeable stay in the batch.
	cfg := testConfig(t)
	pool := drive.NewPool(cfg)
	fake := &fakeDeleteDrive{children: map[string][]map[string]interface{}{}, gone: map[string]bool{}}
	svc := fake.service(t)
	pool.SetClient("a@example.com", svc)
	cache := newCannotSeeCache()
	cache.noteCannotSee(svc, "aged")
	cache.noteCannotSee(svc, "freshVerdict")
	cache.mu.Lock()
	cache.bySvc[svc]["aged"] = time.Now().Add(-2 * time.Minute)
	cache.mu.Unlock()
	fresh, aged := cache.splitAgedFinal(svc,
		[]string{"seeable", "aged", "freshVerdict", "unknown"})
	if len(aged) != 1 || aged[0] != "aged" {
		t.Fatalf("aged=%v, want [aged]", aged)
	}
	if len(fresh) != 2 || fresh[0] != "seeable" || fresh[1] != "unknown" {
		t.Fatalf("fresh=%v, want [seeable unknown]", fresh)
	}
}

// Round 40 lows: chunk spread bound, expiry precision,
// reverify double-fire guard, scaleDown sample purity,
// allowed-map copy removal.
func TestRound40Lows(t *testing.T) {
	// Spread bound: density 1/chunk maximally spread
	// falls back every chunk (independence priced ~64%).
	if got := chunkFallbackCalls(5000, crossCheckChunkFolders, 0.04); got != 5000 {
		t.Fatalf("chunkFallbackCalls spread=%d, want 5000", got)
	}
	// Sparse density prices as before.
	if got := chunkFallbackCalls(7000, crossCheckChunkFolders, 0.001); got != 448 {
		t.Fatalf("chunkFallbackCalls sparse=%d, want 448", got)
	}
	// Expiry: depth-1 trees have no needed ancestors
	// beyond the top, so no expiry term; depth>=2 pays.
	shallow := deletePhaseEstimateForDensity(0, 5000, 12, 12, 1, 1, 0)
	if shallow.expiryCalls != 0 {
		t.Fatalf("depth-1 expiryCalls=%d, want 0", shallow.expiryCalls)
	}
	deep := deletePhaseEstimateForDensity(0, 5000, 12, 12, 2, 1, 0)
	if deep.expiryCalls == 0 {
		t.Fatal("depth-2 expiryCalls=0 past cache TTL, want priced")
	}
	// Reverify double-fire: just reverified, next chunk
	// spans the interval -- no second reverify with no
	// deletes between.
	now := time.Now()
	sch := &deleteReverifyScheduler{lastVerify: now}
	if sch.dueWithin(now, 20*time.Second) {
		t.Fatal("dueWithin fired immediately after a reverify (double reverify)")
	}
	sch2 := &deleteReverifyScheduler{
		lastVerify: now.Add(-8 * time.Second), lastCost: 10 * time.Second}
	if !sch2.dueWithin(now, 5*time.Second) {
		t.Fatal("dueWithin no longer pulls a straddling reverify forward")
	}
	// scaleDown sample: successful listings only.
	counter := &deleteListCallCounter{}
	counter.n.Store(1000)
	counter.totalNanos.Store(int64(1000 * time.Millisecond))
	counter.okN.Store(10)
	counter.okNanos.Store(int64(10 * 100 * time.Millisecond))
	if got := counter.measuredLatency(); got != 100*time.Millisecond {
		t.Fatalf("measuredLatency=%v, want 100ms from successful sample only", got)
	}
	if got := counter.okSample(); got != 10 {
		t.Fatalf("okSample=%d, want 10", got)
	}
	// allowed map: no per-sub-batch copy of enumeratedIDs.
	src, err := os.ReadFile("files_ops.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src),
		"allowed := make(map[string]bool, len(enumeratedIDs)+1)") {
		t.Fatal("allowed map still copied per sub-batch")
	}
	if !strings.Contains(string(src), "enumeratedIDs[folderID] = true") {
		t.Fatal("top folder not folded into enumeratedIDs")
	}
	// Debug login must not log password length.
	login, err := os.ReadFile("login.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(login), "pwLen") {
		t.Fatal("debug login still logs password length")
	}
}
