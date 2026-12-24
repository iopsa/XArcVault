package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"drivestash/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// Round 13 performance pass benchmarks: listing conversion/JSON,
// delete enumeration, registry fast paths, twin registry, and the
// landed-candidate snapshot list. Copy paths keep their round 5
// benchmarks (copyStaging / copyIdleProgress).

func BenchmarkListFilesJSON1000(b *testing.B) {
	items := make([]fileItem, 1000)
	for i := range items {
		size := int64(123456)
		modified := "2026-12-19T00:00:00.000Z"
		owner := "a@example.com"
		url := fmt.Sprintf("/api/download/file%04d", i)
		items[i] = fileItem{
			ID: fmt.Sprintf("file%04d", i), Name: fmt.Sprintf("file-%04d.txt", i),
			MimeType: "text/plain", Size: &size, ModifiedTime: &modified,
			DownloadURL: &url, Owner: &owner,
		}
	}
	payload := filesListResponse{CurrentFolder: "abc", IsRoot: true, Files: items}
	req := httptest.NewRequest("GET", "/api/files", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		writeFilesJSON(rec, req, payload)
		if rec.Code != http.StatusOK {
			b.Fatalf("code %d", rec.Code)
		}
	}
}

func BenchmarkToFileItem1000(b *testing.B) {
	files := make([]*gdrive.File, 1000)
	for i := range files {
		files[i] = &gdrive.File{
			Id: fmt.Sprintf("file%04d", i), Name: fmt.Sprintf("file-%04d.txt", i),
			MimeType: "text/plain", Size: 123456,
			ModifiedTime: "2026-12-19T00:00:00.000Z",
			Owners:       []*gdrive.User{{EmailAddress: "A@Example.com"}},
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bufs := listBuffersPool.Get().(*listBuffers)
		items := bufs.items[:0]
		for _, f := range files {
			items = append(items, bufs.toFileItem(f))
		}
		bufs.items = items
		putListBuffers(bufs)
	}
}

// benchEnumDrive serves children listings for a generated tree:
// root -> 50 folders -> 100 files each (5050 descendants).
func benchEnumService(b *testing.B) *gdrive.Service {
	b.Helper()
	children := map[string][]map[string]interface{}{}
	for d := 0; d < 50; d++ {
		dir := fmt.Sprintf("dir%02d", d)
		children["root1"] = append(children["root1"], child(dir, drive.FolderMimeType, "a@example.com"))
		for f := 0; f < 100; f++ {
			children[dir] = append(children[dir],
				child(fmt.Sprintf("%s-file%03d", dir, f), "text/plain", "a@example.com"))
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		files := []map[string]interface{}{}
		for _, parent := range parseParentsQuery(r.URL.Query().Get("q")) {
			for _, c := range children[parent] {
				entry := make(map[string]interface{}, len(c)+1)
				for k, v := range c {
					entry[k] = v
				}
				entry["parents"] = []string{parent}
				files = append(files, entry)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": files})
	})
	srv := httptest.NewServer(mux)
	b.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		b.Fatal(err)
	}
	return svc
}

func BenchmarkEnumerateDescendants5050(b *testing.B) {
	svc := benchEnumService(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		nodes, err := enumerateDescendants(context.Background(), svc, "root1", func([]string) error { return nil })
		if err != nil || len(nodes) != 5050 {
			b.Fatalf("nodes=%d err=%v", len(nodes), err)
		}
	}
}

func BenchmarkFolderDeleteBlocksNoDelete(b *testing.B) {
	// Fast path: no delete running must cost no Drive calls and
	// (nearly) no allocation — it runs on every mutation.
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		blocked, err := folderDeleteBlocks(context.Background(), nil, nil, drive.HealthStamp{}, "file1", "fold1")
		if blocked || err != nil {
			b.Fatalf("blocked=%v err=%v", blocked, err)
		}
	}
}

func BenchmarkUploadTwinAcquireRelease(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		twin := acquireUploadTwin("fold1", "a.txt")
		_ = twin.Overlapped()
		twin.Release()
	}
}

func BenchmarkSnapshotLandedCandidates(b *testing.B) {
	now := time.Now()
	files := make([]map[string]interface{}, 0, 100)
	for i := 0; i < 100; i++ {
		files = append(files, landedCandidateJSON(fmt.Sprintf("cand%03d", i), now))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v3/files", func(w http.ResponseWriter, r *http.Request) {
		// Honour the fields mask like real Drive: the snapshot
		// asks for ids only.
		if strings.Contains(r.URL.Query().Get("fields"), "files(id)") {
			ids := make([]map[string]interface{}, len(files))
			for i, f := range files {
				ids[i] = map[string]interface{}{"id": f["id"]}
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": ids})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"files": files})
	})
	srv := httptest.NewServer(mux)
	b.Cleanup(srv.Close)
	svc, err := gdrive.NewService(context.Background(),
		option.WithEndpoint(srv.URL+"/drive/v3/"), option.WithoutAuthentication())
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snap := snapshotLandedCandidates(context.Background(), svc, "abc", "hello.txt", 5)
		if !snap.complete || len(snap.ids) != 100 {
			b.Fatalf("complete=%v ids=%d", snap.complete, len(snap.ids))
		}
	}
}
