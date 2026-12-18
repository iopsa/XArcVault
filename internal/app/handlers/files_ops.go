package handlers

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"xarcvault/internal/app/config"
	"xarcvault/internal/app/drive"

	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/googleapi"
)

// checkDestFolder verifies a destination/parent folder: inside the archive
// subtree, not trashed (itself or via an ancestor), and actually a folder.
// The configured root skips the mimeType probe (it is a folder by
// configuration, and some pooled accounts cannot read the root node itself).
// Returns (status, detail, ok); detail is client-safe.
func checkDestFolder(ctx context.Context, cfg *config.Config, pool *drive.Pool, svc *gdrive.Service, id string, stamp drive.HealthStamp) (int, string, bool) {
	return checkDestFolderMode(ctx, cfg, pool, svc, id, stamp, false)
}

// checkDestFolderFresh is checkDestFolder with fresh (uncached) Drive
// reads, for re-verification after a wait.
func checkDestFolderFresh(ctx context.Context, cfg *config.Config, pool *drive.Pool, svc *gdrive.Service, id string, stamp drive.HealthStamp) (int, string, bool) {
	return checkDestFolderMode(ctx, cfg, pool, svc, id, stamp, true)
}

func checkDestFolderMode(ctx context.Context, cfg *config.Config, pool *drive.Pool, svc *gdrive.Service, id string, stamp drive.HealthStamp, fresh bool) (int, string, bool) {
	var verdict drive.ArchiveVerdict
	if fresh {
		verdict = pool.CheckWithinArchiveRootFresh(ctx, svc, id, stamp)
	} else {
		verdict = pool.CheckWithinArchiveRoot(ctx, svc, id, stamp)
	}
	if verdict.Trashed {
		return http.StatusGone, "Destination folder is in the trash.", false
	}
	if verdict.Uncertain {
		return http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.", false
	}
	if !verdict.Allowed {
		return http.StatusForbidden, "Destination folder is outside the archive.", false
	}
	if id != cfg.RootFolderID() {
		// NodeInfo (cached) even in fresh mode: the verdict
		// walk above just re-read this very node fresh and
		// refreshed the metadata cache with it, so a second
		// fresh Get of the same node was a duplicate Drive
		// call on every rename/move/CreateFolder/upload
		// recheck. A cache miss (evicted/cleared between the
		// two) still fetches, and a newer entry written by a
		// concurrent walk is fresher, never staler, than the
		// verdict's own read.
		info, err := pool.NodeInfo(ctx, svc, id, stamp)
		if err != nil {
			log.Printf("Failed to verify destination folder %s: %v", id, err)
			return http.StatusInternalServerError, "Failed to verify the destination folder.", false
		}
		if info.Trashed {
			return http.StatusGone, "Destination folder is in the trash.", false
		}
		if !info.IsFolder {
			return http.StatusBadRequest, "Destination is not a folder.", false
		}
	}
	return 0, "", true
}

// driveCallTimeout bounds one Drive mutation call (delete/restore/rename)
// so a hung Google request cannot pin the handler indefinitely.
const driveCallTimeout = 30 * time.Second

// driveErrorStatus maps a Drive mutation failure to a client status
// where the upstream verdict is distinguishable (L14): a definitive
// 404/403 from Google stays 404/403; everything else (401 dead grant,
// 429 quota, 5xx, network/timeout) is an upstream failure, 502 —
// never a generic 500 that hides whether the file exists.
func driveErrorStatus(err error) int {
	var gerr *googleapi.Error
	if errors.As(err, &gerr) {
		switch gerr.Code {
		case http.StatusNotFound:
			return http.StatusNotFound
		case http.StatusForbidden:
			return http.StatusForbidden
		}
	}
	return http.StatusBadGateway
}

// folderCreateLocks serializes find-or-create per (parent, name) so two
// parallel upload queues ensuring the same directory cannot both miss
// the search and create duplicates, while unrelated folders proceed in
// parallel (round 10: the old single global slot made different trees
// queue behind each other). Each key is a 1-slot channel so acquisition
// can time out; entries are refcounted and removed when idle.
var folderCreateLocks = struct {
	sync.Mutex
	byKey map[string]*folderCreateLock
}{byKey: map[string]*folderCreateLock{}}

type folderCreateLock struct {
	slot chan struct{}
	refs int
}

// folderCreateWaitTimeout bounds waiting for the find-or-create slot;
// folderCreateCallTimeout is the SINGLE deadline for the recheck +
// find + create performed while holding it, so one holder can block
// the slot for at most that long in total. Vars so tests can shrink
// them.
var (
	folderCreateWaitTimeout = 30 * time.Second
	folderCreateCallTimeout = 30 * time.Second
)

// acquireFolderCreate takes the (parent, name) find-or-create slot or
// gives up on timeout / caller cancellation. Returns the release func.
func acquireFolderCreate(ctx context.Context, parentID, name string) (func(), bool) {
	key := parentID + "\x00" + name
	folderCreateLocks.Lock()
	lk, ok := folderCreateLocks.byKey[key]
	if !ok {
		lk = &folderCreateLock{slot: make(chan struct{}, 1)}
		folderCreateLocks.byKey[key] = lk
	}
	lk.refs++
	folderCreateLocks.Unlock()
	releaseRef := func() {
		folderCreateLocks.Lock()
		lk.refs--
		if lk.refs == 0 {
			delete(folderCreateLocks.byKey, key)
		}
		folderCreateLocks.Unlock()
	}
	timer := time.NewTimer(folderCreateWaitTimeout)
	defer timer.Stop()
	select {
	case lk.slot <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-lk.slot; releaseRef() }) }, true
	case <-timer.C:
		releaseRef()
		return nil, false
	case <-ctx.Done():
		releaseRef()
		return nil, false
	}
}

// CreateFolder mirrors POST /api/folder: auth at route,
// text fields (name, parent_id), subtree verification, files.create.
//
// It is find-or-create: when a non-trashed folder with the same name already
// exists under the parent, that folder is returned instead of a duplicate.
// This is the backend contract the upload queue's ensureArchiveFolder()
// relies on when recreating a dropped directory tree (its client-side cache
// alone cannot dedupe across reloads/queues).
func CreateFolder(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := parseTextBody(cfg, w, r)
		if !ok {
			return
		}
		name := sanitizeName(trim(body["name"]))
		parentID := body["parent_id"]
		target := parentID
		if target == "" {
			target = cfg.RootFolderID()
		}

		if target == rootPlaceholder || target == "" {
			writeErr(w, http.StatusBadRequest, "ROOT_FOLDER_ID is not configured yet.")
			return
		}
		if name == "" {
			writeErr(w, http.StatusBadRequest, "Invalid folder name.")
			return
		}
		if !isValidDriveID(target) {
			writeErr(w, http.StatusBadRequest, "Invalid parent_id.")
			return
		}

		if pool.Size() == 0 && pool.ReloadDirty() {
			// Like ListFiles/Download/Upload (round 9 M8): a
			// failed reload can leave the pool empty while
			// accounts exist on disk — retry it (throttled,
			// dirty-aware) before declaring none connected,
			// instead of 503ing every folder creation until
			// some other route happens to reload.
			boundedReload(r.Context(), pool.ReloadThrottled)
		}
		client, stamp, err := pool.PrimaryClientStamped()
		if err != nil {
			log.Printf("CreateFolder: no primary client: %v", err)
			writeErr(w, http.StatusServiceUnavailable, "No Google Drive account is connected yet.")
			return
		}

		if folderDeleteInProgress(target) {
			writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
			return
		}
		if status, detail, ok := checkDestFolder(r.Context(), cfg, pool, client, target, stamp); !ok {
			// Keep the historical wording for the outside-archive case.
			if status == http.StatusForbidden {
				detail = "Parent folder is outside the archive."
			}
			writeErr(w, status, detail)
			return
		}

		releaseFolderCreate, ok := acquireFolderCreate(r.Context(), target, name)
		if !ok {
			// Distinct code + Retry-After so the panel retries this
			// transient busy state (find-or-create is idempotent)
			// instead of failing the upload/manual creation; other
			// 503s (no account connected) are not retried.
			w.Header().Set("Retry-After", "5")
			writeJSON(w, http.StatusServiceUnavailable, map[string]interface{}{
				"detail": "Folder creation is busy. Try again shortly.",
				"code":   "folder_create_busy",
			})
			return
		}
		defer releaseFolderCreate()
		// ONE deadline for everything done while holding the slot —
		// destination recheck, find, and create — so the slot's
		// worst-case hold time is folderCreateCallTimeout total, not
		// that per phase. The frontend retry budget is sized
		// against wait+hold (see FOLDER_CREATE_RETRY_BUDGET_MS in
		// app.js).
		callCtx, cancelCall := context.WithTimeout(r.Context(), folderCreateCallTimeout)
		defer cancelCall()
		// Re-verify the destination AFTER acquiring the slot, with
		// fresh reads and the current primary client: while this
		// request queued (up to folderCreateWaitTimeout) the parent
		// may have been trashed/moved out of the archive, the root
		// may have changed, or the pool may have reloaded — the
		// pre-queue check describes a moment that no longer exists.
		client, stamp, err = pool.PrimaryClientStamped()
		if err != nil {
			log.Printf("CreateFolder: no primary client after slot acquire: %v", err)
			writeErr(w, http.StatusServiceUnavailable, "No Google Drive account is connected yet.")
			return
		}
		if folderDeleteInProgress(target) {
			writeErr(w, http.StatusConflict, "That folder is being deleted. Try again shortly.")
			return
		}
		if status, detail, ok := checkDestFolderFresh(callCtx, cfg, pool, client, target, stamp); !ok {
			if status == http.StatusForbidden {
				detail = "Parent folder is outside the archive."
			}
			writeErr(w, status, detail)
			return
		}

		// Find first: an existing same-name folder under this parent wins.
		query := "'" + escapeDriveQueryValue(target) + "' in parents" +
			" and name = '" + escapeDriveQueryValue(name) + "'" +
			" and mimeType = '" + drive.FolderMimeType + "' and trashed = false"
		existing, err := client.Files.List().
			Q(query).
			PageSize(10).
			Fields("files(id, name)").
			OrderBy("createdTime").
			Context(callCtx).Do()
		if err != nil {
			pool.HandleAuthError(stamp, err)
			log.Printf("Failed to search for existing folder %q: %v", name, err)
			writeErr(w, http.StatusInternalServerError, "Failed to create the folder.")
			return
		}
		for _, f := range existing.Files {
			if f != nil && f.Id != "" {
				writeJSON(w, http.StatusOK, folderCreatedResponse{
					Status:   "success",
					Folder:   map[string]string{"id": f.Id, "name": f.Name},
					Existing: true,
				})
				return
			}
		}

		folder, err := client.Files.Create(&gdrive.File{
			Name:     name,
			MimeType: drive.FolderMimeType,
			Parents:  []string{target},
		}).Fields("id, name").Context(callCtx).Do()
		if err != nil {
			pool.HandleAuthError(stamp, err)
			log.Printf("Failed to create folder %q: %v", name, err)
			writeErr(w, http.StatusInternalServerError, "Failed to create the folder.")
			return
		}
		pool.MarkInArchive(folder.Id)
		auditLog(cfg, "create_folder", name+" in "+target)
		writeJSON(w, http.StatusOK, folderCreatedResponse{
			Status: "success",
			Folder: map[string]string{"id": folder.Id, "name": folder.Name},
		})
	})
}

type folderCreatedResponse struct {
	Status   string            `json:"status"`
	Folder   map[string]string `json:"folder"`
	Existing bool              `json:"existing,omitempty"`
}

func trim(s string) string {
	return strings.TrimSpace(s)
}

// DeleteFile handles DELETE /api/files/:file_id: PERMANENT delete
// (user decision 2026-12-18 — quota freed immediately, no trash, no
// undo; login + confirm dialog only, no step-up). Folders are emptied
// first: every descendant is deleted via its OWNER account, because
// Google only permanently deletes descendants owned by the deleting
// account and moves other owners' files to their My Drive root
// (round 10 H1 — quota leak + files lost from the archive).
// The archive root and already-trashed items (or items under a trashed
// ancestor) are rejected.
func DeleteFile(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "Invalid file_id.")
			return
		}
		if fileID == cfg.RootFolderID() {
			writeErr(w, http.StatusForbidden, "The archive root folder cannot be deleted.")
			return
		}

		found := pool.FindFileOwner(r.Context(), fileID)
		if found == nil {
			// Fallback: maybe a new account was connected meanwhile.
			// Throttled to prevent quota amplification.
			if boundedReload(r.Context(), pool.ReloadThrottled) {
				found = pool.FindFileOwner(r.Context(), fileID)
			}
		}
		if found == nil {
			if poolScanMayBeTransient(pool) {
				writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			writeErr(w, http.StatusNotFound, "File not found in the storage pool.")
			return
		}
		if found.File != nil && found.File.Trashed {
			writeErr(w, http.StatusGone, "File is already in the trash.")
			return
		}

		// Only files inside the archive subtree may be deleted.
		// Fresh (uncached) ancestry: a cached verdict must not let a
		// file moved out of the archive since be deleted (TOCTOU).
		verdict := pool.CheckWithinArchiveRootFresh(r.Context(), found.Service, fileID, found.Stamp)
		if verdict.Trashed {
			writeErr(w, http.StatusGone, "File is in the trash.")
			return
		}
		if verdict.Uncertain {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}

		if folderDeleteInProgress(fileID) {
			writeErr(w, http.StatusConflict, "That folder is already being deleted.")
			return
		}
		isFolder := found.File != nil && found.File.MimeType == drive.FolderMimeType
		if isFolder {
			deleteFolderTree(cfg, pool, w, r, fileID, found)
			return
		}
		delCtx, delCancel := context.WithTimeout(r.Context(), driveCallTimeout)
		err := found.Service.Files.Delete(fileID).SupportsAllDrives(true).Context(delCtx).Do()
		delCancel()
		if err != nil {
			pool.HandleAuthError(found.Stamp, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be deleted here.")
				return
			}
			log.Printf("Failed to delete %s: %v", fileID, err)
			// A 404 means it is already gone: drop stale caches
			// so listings/lookups stop resurrecting it.
			if driveErrorStatus(err) == http.StatusNotFound {
				pool.AncestryDelete(fileID)
				pool.MetaDelete(fileID)
				drive.FindCacheDelete(fileID)
			}
			writeErr(w, driveErrorStatus(err), "Failed to delete the file.")
			return
		}
		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		pool.InvalidateQuota(found.Email)
		log.Printf("Permanently deleted %s on account %s", fileID, found.Email)
		auditLogReq(cfg, r, "delete", fileID+" via "+found.Email)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"account": found.Email,
			"message": "Deleted permanently. Storage quota freed.",
		})
	})
}

// Bounds for recursive folder delete. Enumeration beyond the cap is
// refused BEFORE anything is deleted (honest failure, no partial
// orphaning); the overall deadline is generous because thousands of
// per-owner deletes legitimately take minutes, and it runs detached
// from client disconnect so a closed tab cannot strand a half-emptied
// folder. Vars so tests can shrink them.
var (
	maxDeleteDescendants = 10000
	folderDeleteTimeout  = 5 * time.Minute
	deleteParallelism    = 8
)

// deleteInProgress registry (round 11 M1): folder ids whose tree is
// being permanently deleted. Move/CreateFolder/upload/delete check
// it so panel operations cannot race the 5-minute delete window
// (upload into a dying folder, move a file out mid-delete and have
// it deleted from its new home, double delete). The top folder is
// registered before enumeration; descendant folders are added once
// enumerated. External Drive-UI changes cannot be locked out — the
// empty-check before each folder delete (H1) is the backstop.
var deleteInProgress = struct {
	sync.Mutex
	ids map[string]int
}{ids: map[string]int{}}

func folderDeleteInProgress(id string) bool {
	if id == "" {
		return false
	}
	deleteInProgress.Lock()
	defer deleteInProgress.Unlock()
	return deleteInProgress.ids[id] > 0
}

// acquireFolderDelete registers id; false if already registered.
func acquireFolderDelete(id string) bool {
	deleteInProgress.Lock()
	defer deleteInProgress.Unlock()
	if deleteInProgress.ids[id] > 0 {
		return false
	}
	deleteInProgress.ids[id] = 1
	return true
}

func registerFolderDelete(id string) {
	deleteInProgress.Lock()
	deleteInProgress.ids[id]++
	deleteInProgress.Unlock()
}

func releaseFolderDelete(ids ...string) {
	deleteInProgress.Lock()
	for _, id := range ids {
		if deleteInProgress.ids[id] <= 1 {
			delete(deleteInProgress.ids, id)
		} else {
			deleteInProgress.ids[id]--
		}
	}
	deleteInProgress.Unlock()
}

type deleteNode struct {
	id       string
	owner    string // normalized; "" = unknown (shared drive) -> folder owner's service
	depth    int
	isFolder bool
}

// listChildren pages one folder's children (incl. trashed).
func listChildren(ctx context.Context, svc *gdrive.Service, folderID string) ([]*gdrive.File, error) {
	var out []*gdrive.File
	pageToken := ""
	for {
		call := svc.Files.List().
			Q("'" + escapeDriveQueryValue(folderID) + "' in parents").
			PageSize(1000).
			Fields("nextPageToken, files(id, mimeType, owners(emailAddress))").
			SupportsAllDrives(true).
			IncludeItemsFromAllDrives(true)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		pageCtx, cancel := context.WithTimeout(ctx, driveCallTimeout)
		res, err := call.Context(pageCtx).Do()
		cancel()
		if err != nil {
			return nil, err
		}
		out = append(out, res.Files...)
		if res.NextPageToken == "" {
			return out, nil
		}
		pageToken = res.NextPageToken
	}
}

// enumerateDescendants lists every descendant of folderID (including
// trashed ones — permanent delete must free their quota too) via
// svc, BFS level by level with bounded parallel listing (round 11
// M2: sequential listing of thousands of subfolders burned the
// whole deadline before deleting anything). Shortcuts are leaves.
// Cycles/multi-parent duplicates are visited once.
func enumerateDescendants(ctx context.Context, svc *gdrive.Service, folderID string) ([]deleteNode, error) {
	var nodes []deleteNode
	visited := map[string]bool{folderID: true}
	type queueItem struct {
		id    string
		depth int
	}
	level := []queueItem{{folderID, 0}}
	for len(level) > 0 {
		type result struct {
			parent   queueItem
			children []*gdrive.File
			err      error
		}
		results := make([]result, len(level))
		sem := make(chan struct{}, deleteParallelism)
		var wg sync.WaitGroup
		for i, cur := range level {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int, cur queueItem) {
				defer wg.Done()
				defer func() { <-sem }()
				children, err := listChildren(ctx, svc, cur.id)
				results[i] = result{cur, children, err}
			}(i, cur)
		}
		wg.Wait()
		var next []queueItem
		for _, res := range results {
			if res.err != nil {
				return nil, res.err
			}
			for _, f := range res.children {
				if f == nil || f.Id == "" || visited[f.Id] {
					continue
				}
				visited[f.Id] = true
				owner := ""
				for _, o := range f.Owners {
					if o != nil && drive.NormalizeAccountEmail(o.EmailAddress) != "" {
						owner = drive.NormalizeAccountEmail(o.EmailAddress)
						break
					}
				}
				isFolder := f.MimeType == drive.FolderMimeType
				nodes = append(nodes, deleteNode{id: f.Id, owner: owner, depth: res.parent.depth + 1, isFolder: isFolder})
				if len(nodes) > maxDeleteDescendants {
					return nil, errTooManyDescendants
				}
				if isFolder {
					next = append(next, queueItem{f.Id, res.parent.depth + 1})
				}
			}
		}
		level = next
	}
	return nodes, nil
}

var errTooManyDescendants = errors.New("too many descendants")

// folderStillHasChildren re-lists a folder via its owner's service
// right before deleting it (round 11 H1): any remaining child —
// failed delete, concurrently added, invisible at enumeration —
// means deleting the folder would orphan that child to its owner's
// My Drive root. Remaining children count as failure; the folder
// is kept so a retry can reach them.
func folderStillHasChildren(ctx context.Context, svc *gdrive.Service, folderID string) (bool, error) {
	callCtx, cancel := context.WithTimeout(ctx, driveCallTimeout)
	defer cancel()
	res, err := svc.Files.List().
		Q("'" + escapeDriveQueryValue(folderID) + "' in parents").
		PageSize(1).
		Fields("files(id)").
		SupportsAllDrives(true).
		IncludeItemsFromAllDrives(true).
		Context(callCtx).Do()
	if err != nil {
		return true, err
	}
	return len(res.Files) > 0, nil
}

// deleteFolderTree permanently deletes a folder and all descendants,
// each via its owner account's service, deepest first. Any failure
// stops shallower levels (round 11 H1): a parent folder is never
// deleted while a child delete failed, so cross-owner files are
// never orphaned out of the archive. Partial failures are reported
// honestly and the remaining tree stays reachable for retry.
func deleteFolderTree(cfg *config.Config, pool *drive.Pool, w http.ResponseWriter, r *http.Request, folderID string, found *drive.Found) {
	// M3: resolve the TOP folder's owner up front. A folder owned
	// outside the pool must be refused before its pooled contents
	// are deleted around it.
	topSvc, topStamp, topEmail := found.Service, found.Stamp, found.Email
	if found.File != nil {
		for _, o := range found.File.Owners {
			if o == nil {
				continue
			}
			owner := drive.NormalizeAccountEmail(o.EmailAddress)
			if owner == "" {
				continue
			}
			svc, stamp := pool.ClientByEmailStamped(owner)
			if svc == nil {
				writeErr(w, http.StatusForbidden, "This folder is owned by an account outside the storage pool, so it cannot be deleted here.")
				return
			}
			topSvc, topStamp, topEmail = svc, stamp, owner
			break
		}
	}
	if !acquireFolderDelete(folderID) {
		writeErr(w, http.StatusConflict, "That folder is already being deleted.")
		return
	}
	registered := []string{folderID}
	defer func() { releaseFolderDelete(registered...) }()

	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), folderDeleteTimeout)
	defer cancel()
	nodes, err := enumerateDescendants(ctx, topSvc, folderID)
	if err != nil {
		pool.HandleAuthError(topStamp, err)
		if errors.Is(err, errTooManyDescendants) {
			writeErr(w, http.StatusBadRequest, "Folder contains too many items to delete at once. Delete some contents first.")
			return
		}
		log.Printf("Failed to enumerate folder %s for delete: %v", folderID, err)
		writeErr(w, http.StatusBadGateway, "Failed to list the folder contents. Nothing was deleted.")
		return
	}
	for _, n := range nodes {
		if n.isFolder {
			registerFolderDelete(n.id)
			registered = append(registered, n.id)
		}
	}
	// Resolve owner services up front: a descendant owned outside
	// the pool cannot be permanently deleted here, and deleting
	// the folder around it would orphan it — refuse before
	// deleting anything.
	services := map[string]*gdrive.Service{}
	stamps := map[string]drive.HealthStamp{}
	affected := map[string]bool{topEmail: true}
	for _, n := range nodes {
		if n.owner == "" {
			continue
		}
		affected[n.owner] = true
		if _, ok := services[n.owner]; ok {
			continue
		}
		svc, stamp := pool.ClientByEmailStamped(n.owner)
		if svc == nil {
			writeErr(w, http.StatusForbidden, "This folder contains files owned by an account outside the storage pool, so it cannot be deleted here.")
			return
		}
		services[n.owner] = svc
		stamps[n.owner] = stamp
	}
	svcFor := func(n deleteNode) (*gdrive.Service, drive.HealthStamp) {
		if n.owner != "" {
			return services[n.owner], stamps[n.owner]
		}
		return topSvc, topStamp
	}
	// Deepest first, parallel within one depth level; STOP at the
	// first level with failures (H1).
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].depth > nodes[j].depth })
	deleted := 0
	var failures int
	var firstErr error
	for i := 0; i < len(nodes) && failures == 0; {
		j := i
		for j < len(nodes) && nodes[j].depth == nodes[i].depth {
			j++
		}
		level := nodes[i:j]
		sem := make(chan struct{}, deleteParallelism)
		var wg sync.WaitGroup
		var mu sync.Mutex
		recordFail := func(err error) {
			mu.Lock()
			failures++
			if firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}
		for _, n := range level {
			wg.Add(1)
			sem <- struct{}{}
			go func(n deleteNode) {
				defer wg.Done()
				defer func() { <-sem }()
				svc, stamp := svcFor(n)
				if n.isFolder {
					// Empty-check via owner service: never
					// delete a folder that still has
					// children (orphan prevention).
					has, herr := folderStillHasChildren(ctx, svc, n.id)
					if herr != nil {
						pool.HandleAuthError(stamp, herr)
						recordFail(herr)
						return
					}
					if has {
						recordFail(errors.New("folder " + n.id + " still has children"))
						return
					}
				}
				callCtx, callCancel := context.WithTimeout(ctx, driveCallTimeout)
				err := svc.Files.Delete(n.id).SupportsAllDrives(true).Context(callCtx).Do()
				callCancel()
				if err != nil && driveErrorStatus(err) != http.StatusNotFound {
					pool.HandleAuthError(stamp, err)
					recordFail(err)
					return
				}
				pool.AncestryDelete(n.id)
				pool.MetaDelete(n.id)
				drive.FindCacheDelete(n.id)
				mu.Lock()
				deleted++
				mu.Unlock()
			}(n)
		}
		wg.Wait()
		i = j
	}
	quotaEmails := make([]string, 0, len(affected))
	for e := range affected {
		quotaEmails = append(quotaEmails, e)
	}
	pool.InvalidateQuota(quotaEmails...)
	if failures > 0 {
		log.Printf("Folder %s delete partial: %d deleted, %d failed (first: %v); remaining tree kept", folderID, deleted, failures, firstErr)
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"detail":  "Some items in the folder could not be deleted. The remaining folder was kept; try again.",
			"deleted": deleted,
			"failed":  failures,
		})
		return
	}
	// Top folder empty-check too (concurrent adds after enumeration).
	if has, herr := folderStillHasChildren(ctx, topSvc, folderID); herr != nil || has {
		if herr != nil {
			pool.HandleAuthError(topStamp, herr)
		}
		log.Printf("Folder %s not empty after emptying (has=%v err=%v); kept", folderID, has, herr)
		auditLogReq(cfg, r, "delete_partial", folderID+" via "+topEmail)
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{
			"detail":  "New items appeared in the folder while deleting. The folder was kept; try again.",
			"deleted": deleted,
			"failed":  1,
		})
		return
	}
	delCtx, delCancel := context.WithTimeout(ctx, driveCallTimeout)
	err = topSvc.Files.Delete(folderID).SupportsAllDrives(true).Context(delCtx).Do()
	delCancel()
	if err != nil && driveErrorStatus(err) != http.StatusNotFound {
		pool.HandleAuthError(topStamp, err)
		log.Printf("Failed to delete emptied folder %s: %v", folderID, err)
		writeErr(w, driveErrorStatus(err), "Folder contents were deleted, but the folder itself could not be deleted. Try again.")
		return
	}
	pool.AncestryDelete(folderID)
	pool.MetaDelete(folderID)
	drive.FindCacheDelete(folderID)
	log.Printf("Permanently deleted folder %s (%d descendants) via %s", folderID, deleted, topEmail)
	auditLogReq(cfg, r, "delete", folderID+" via "+topEmail)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "success",
		"account": topEmail,
		"deleted": deleted + 1,
		"message": "Deleted permanently. Storage quota freed.",
	})
}

// isOwnerResult detects the non-owner fallback case: the returned client is
// merely a viewer, and the actual owner email (if any) is outside the pool.
// An owner entry with an empty EmailAddress (Drive sometimes omits it,
// e.g. shared-drive items) is UNKNOWN, not foreign (L14): it must not
// turn a Drive failure into a misleading "owned outside the pool" 403.
// Only a non-empty owner that matches neither the acting account nor
// any pooled account is foreign; Drive itself remains the arbiter for
// the unknown case (its 403 is mapped by driveErrorStatus).
func isOwnerResult(found *drive.Found, fileID string, pool *drive.Pool) bool {
	if found.File == nil || len(found.File.Owners) == 0 {
		return true
	}
	acting := drive.NormalizeAccountEmail(found.Email)
	known := false
	for _, owner := range found.File.Owners {
		if owner == nil {
			continue
		}
		email := drive.NormalizeAccountEmail(owner.EmailAddress)
		if email == "" {
			continue
		}
		known = true
		if email == acting {
			return true
		}
		if pool != nil {
			for _, pooled := range pool.Emails() {
				if email == drive.NormalizeAccountEmail(pooled) {
					return true
				}
			}
		}
	}
	return !known
}

// RestoreFile handles POST /api/files/:file_id/restore — undo a trash move.
// Trashed state never blocks restore (that is its whole purpose), but the
// item must still belong to the archive subtree.
func RestoreFile(cfg *config.Config, pool *drive.Pool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fileID := r.PathValue("file_id")
		if !isValidDriveID(fileID) {
			writeErr(w, http.StatusBadRequest, "Invalid file_id.")
			return
		}
		found := pool.FindFileOwner(r.Context(), fileID)
		if found == nil && boundedReload(r.Context(), pool.ReloadThrottled) {
			found = pool.FindFileOwner(r.Context(), fileID)
		}
		if found == nil {
			if poolScanMayBeTransient(pool) {
				writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
				return
			}
			writeErr(w, http.StatusNotFound, "File not found in the storage pool.")
			return
		}
		verdict := pool.CheckWithinArchiveRootAllowTrashedFresh(r.Context(), found.Service, fileID, found.Stamp)
		if verdict.Uncertain {
			writeErr(w, http.StatusServiceUnavailable, "Storage is temporarily unavailable. Try again shortly.")
			return
		}
		if !verdict.Allowed {
			writeErr(w, http.StatusForbidden, "File is outside the archive.")
			return
		}
		untrash := &gdrive.File{Trashed: false}
		untrash.ForceSendFields = []string{"Trashed"}
		untrashCtx, untrashCancel := context.WithTimeout(r.Context(), driveCallTimeout)
		_, err := found.Service.Files.Update(fileID, untrash).SupportsAllDrives(true).Context(untrashCtx).Do()
		untrashCancel()
		if err != nil {
			pool.HandleAuthError(found.Stamp, err)
			if !isOwnerResult(found, fileID, pool) {
				writeErr(w, http.StatusForbidden, "This file is owned by an account outside the storage pool, so it cannot be restored here.")
				return
			}
			log.Printf("Failed to restore %s: %v", fileID, err)
			// 404/403 stay distinguishable; upstream faults are
			// 502, not a generic 500 (L14).
			writeErr(w, driveErrorStatus(err), "Restore failed.")
			return
		}
		pool.AncestryDelete(fileID)
		pool.MetaDelete(fileID)
		drive.FindCacheDelete(fileID)
		auditLogReq(cfg, r, "restore", fileID+" via "+found.Email)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"status":  "success",
			"account": found.Email,
			"message": "Restored from trash.",
		})
	})
}
