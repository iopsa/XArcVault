package handlers

import (
	"context"

	"golang.org/x/oauth2"
	gdrive "google.golang.org/api/drive/v3"
	"google.golang.org/api/option"
)

// newDriveService builds a Drive v3 client around an oauth2 token source.
func newDriveService(ctx context.Context, ts oauth2.TokenSource) (*gdrive.Service, error) {
	return gdrive.NewService(ctx, option.WithTokenSource(ts))
}
