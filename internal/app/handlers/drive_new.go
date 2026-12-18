package handlers

import (
	"context"
	"errors"
	"time"

	"xarcvault/internal/app/drive"

	"golang.org/x/oauth2"
	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// newDriveService builds a Drive v3 client around an oauth2 token source.
func newDriveService(ctx context.Context, ts oauth2.TokenSource) (*gdrive.Service, error) {
	return gdrive.NewService(ctx, option.WithTokenSource(ts))
}

// reloadPoolAfterMutation reloads the pool after a persisted
// mutation (delete, credential rotation, connect, backup import)
// on a detached, bounded context: the mutation already committed,
// so a client disconnect must not cancel the reload and leave the
// stale snapshot pooled (for a deleted service account, its
// private key). Each call gets its own budget — the OAuth
// callback's exchange deadline must not starve the reload, and a
// backup rollback reload must not inherit the import load's
// spent budget. Values on ctx (token-lock-held marker) survive
// WithoutCancel.
func reloadPoolAfterMutation(ctx context.Context, pool *drive.Pool) error {
	loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
	defer cancel()
	return pool.Load(loadCtx)
}

// poolReloadDegradedWarning is the caller-facing text for a
// degraded reload, shared by every mutation response that
// surfaces one (DeleteAccount wording).
const poolReloadDegradedWarning = "The storage pool reload was degraded: another account failed to load and a reload retry is pending. Check the storage pool / server log."

// poolReloadOutcome classifies a reloadPoolAfterMutation result
// for response surfacing. A degraded load (ErrPoolLoadDegraded)
// DID swap the snapshot in — the mutation is live in the pool,
// some other account failed to load and reloadDirty stays set
// for the retry — so it must not be labelled pool_reload_failed
// (which tells the admin the pool still runs the old clients
// and to save again/restart). Only a hard failure, where the
// old snapshot is still pooled, is "failed". A nil error with
// the pool still dirty (a concurrent load failed meanwhile) is
// degraded, matching DeleteAccount.
func poolReloadOutcome(err error, pool *drive.Pool) (failed, degraded bool) {
	if err != nil && !errors.Is(err, drive.ErrPoolLoadDegraded) {
		return true, false
	}
	if errors.Is(err, drive.ErrPoolLoadDegraded) || (pool != nil && pool.ReloadDirty()) {
		return false, true
	}
	return false, false
}
