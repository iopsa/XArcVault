package drive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"xarcvault/internal/app/config"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// Round 13 performance benchmarks for the drive hot paths:
// cache trim steady state, reservation sweep on Grow, cached
// ancestry/descendant walks, quota cache hit + account
// selection, and the small parents dedupe.

func BenchmarkRound13TrimCacheMapSteadyState(b *testing.B) {
	const max = ancestryMaxSize
	m := make(map[int]ancestryEntry, max+1)
	now := time.Now()
	for i := 0; i < max; i++ {
		m[i] = ancestryEntry{expires: now.Add(time.Hour)}
	}
	// Steady-state churn: one entry expires per store while
	// the map sits at max, so each store crosses the cap by
	// one and the expired scan finds exactly one victim. If
	// trim only drops back to max, the next store re-scans
	// all max entries; headroom eviction scans once per
	// max/4 stores.
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m[i%max] = ancestryEntry{expires: now.Add(-time.Hour)}
		m[max+i] = ancestryEntry{expires: now.Add(time.Hour)}
		trimCacheMap(m, max, func(e ancestryEntry, trimNow time.Time) bool {
			return trimNow.After(e.expires)
		})
	}
}

func BenchmarkRound13TombstoneMark(b *testing.B) {
	var ts deleteTombstones[string]
	ids := make([]string, 1024)
	for i := range ids {
		ids[i] = fmt.Sprintf("file-%d", i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ts.mark(ids[i%len(ids)])
	}
}

func BenchmarkRound13ReservationGrowSweep(b *testing.B) {
	p := reservationTestPool(1<<40, time.Now().Add(time.Hour))
	reservations := make([]*UploadReservation, 0, 512)
	for i := 0; i < 512; i++ {
		reservations = append(reservations, p.NewUploadReservation("a@example.com"))
	}
	defer func() {
		for _, r := range reservations {
			r.Release()
		}
	}()
	r := reservations[0]
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !r.Grow(ctx, 0) {
			b.Fatal("grow failed")
		}
	}
}

func BenchmarkRound13QuotaForCacheHit(b *testing.B) {
	p := &Pool{quota: map[string]quotaEntry{}, health: map[string]accountHealth{}}
	p.quotaMu.Lock()
	p.quota["a@example.com"] = quotaEntry{
		val:     AccountQuota{Email: "a@example.com", Free: 1 << 30, Health: HealthOK},
		expires: time.Now().Add(time.Hour),
	}
	p.quotaMu.Unlock()
	stamp := p.CaptureHealthStamp("a@example.com")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if q := p.quotaFor(ctx, stamp, nil); q.Free < 0 {
			b.Fatal("cache hit missed")
		}
	}
}

func BenchmarkRound13ReserveUpload(b *testing.B) {
	p := reservationTestPool(1<<40, time.Now().Add(time.Hour))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !p.ReserveUpload("a@example.com", 1) {
			b.Fatal("reserve failed")
		}
		p.ReleaseUpload("a@example.com", 1)
	}
}

func BenchmarkRound13DedupeParents(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		parents := []string{"abc", "def", "abc", "ghi"}
		if got := dedupeStrings(parents); len(got) != 3 {
			b.Fatal("dedupe wrong")
		}
	}
}

func BenchmarkRound13ProofWithChain(b *testing.B) {
	ids := make([]string, 26)
	for i := range ids {
		ids[i] = fmt.Sprintf("n%d", i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		proof := proofWith(ids[25])
		for depth := 24; depth >= 0; depth-- {
			proof = proofWith(ids[depth], proof)
		}
		if proof.size != 26 {
			b.Fatal("proof wrong")
		}
	}
}

func benchPool(b *testing.B) *Pool {
	b.Helper()
	dir := b.TempDir()
	cfgPath := filepath.Join(dir, "oauth_config.json")
	content := `{"secret_key":"test-secret-key-0123456789abcdef","token_encryption_key":"test-token-key-0123456789abcdef0","root_folder_id":"abc"}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		b.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		b.Fatal(err)
	}
	return NewPool(cfg)
}

// Cached ancestry walk over a 20-deep chain (nodeMeta hits):
// the per-request authorization path when Drive is not touched.
func BenchmarkRound13CheckWithinCachedChain(b *testing.B) {
	const depth = 20
	nodes := map[string][]string{"abc": {}}
	for i := 0; i < depth; i++ {
		parent := "abc"
		if i+1 < depth {
			parent = fmt.Sprintf("n%d", i+1)
		}
		nodes[fmt.Sprintf("n%d", i)] = []string{parent}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/drive/v3/files/")
		parents, ok := nodes[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"parents": parents, "trashed": false, "mimeType": FolderMimeType,
		})
	}))
	defer srv.Close()
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		b.Fatal(err)
	}
	p := benchPool(b)
	stamp := p.CaptureHealthStamp("a@example.com")
	ctx := context.Background()
	if v := p.CheckWithinArchiveRoot(ctx, svc, "n0", stamp); !v.Allowed {
		b.Fatalf("warm-up verdict = %+v", v)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if v := p.CheckWithinArchiveRoot(ctx, svc, "n0", stamp); !v.Allowed {
			b.Fatalf("verdict = %+v", v)
		}
	}
}

func BenchmarkRound13FindCacheHit(b *testing.B) {
	ClearFindCache()
	defer ClearFindCache()
	findCacheStore("file1", &Found{Email: "a@example.com"})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if hit, ok := findCacheGet("file1"); !ok || hit == nil {
			b.Fatal("find cache miss")
		}
	}
}

// Upload account selection with every quota row cache-fresh:
// no Drive probe should happen, only fan-out + selection.
func BenchmarkRound13BestUploadCached(b *testing.B) {
	p := benchPool(b)
	p.mu.Lock()
	for i := 0; i < 12; i++ {
		email := fmt.Sprintf("acct%d@example.com", i)
		p.clients[email] = &gdrive.Service{}
		p.emails = append(p.emails, email)
		p.quota[email] = quotaEntry{
			val:     AccountQuota{Email: email, Free: int64(i+1) << 30, Health: HealthOK},
			expires: time.Now().Add(time.Hour),
		}
	}
	p.mu.Unlock()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := p.BestUploadAccount(ctx); err != nil {
			b.Fatal(err)
		}
	}
}

// Pool-load building blocks: token grouping + grant
// fingerprinting for a 12-account pool (file IO and client
// construction excluded; they dominate a real Load).
func BenchmarkRound13PoolLoadParts(b *testing.B) {
	p := benchPool(b)
	tokens := make(map[string]TokenRecord, 12)
	for i := 0; i < 12; i++ {
		tokens[fmt.Sprintf("acct%d@example.com", i)] = TokenRecord{
			RefreshToken: "refresh-token-value", ClientID: "client-id", ClientSecret: "client-secret",
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		accounts := normalizedTokenAccounts(tokens)
		for _, acct := range accounts {
			_ = p.oauthGrantFingerprint(acct.records[0])
		}
	}
}

func BenchmarkRound13IsTokenRevoked(b *testing.B) {
	err := errString("googleapi: Error 404: File not found: file1, notFound")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if isTokenRevoked(err) {
			b.Fatal("404 classified revoked")
		}
	}
}
