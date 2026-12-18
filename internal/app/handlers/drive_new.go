package handlers

import (
	"context"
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
