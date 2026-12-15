# Changelog

## v1.3.0 — 2026-12-15

### Added
- **Account health**: storage status reports per-account `health`
  (`ok` / `reconnect_required` / `error`); a dead Google grant no longer
  removes the account silently — the panel shows a warning banner and a
  Reconnect action, uploads and the primary client skip the account, and
  `/api/health` reports `accounts_needing_reconnect`.
- **Session revocation**: persisted `session_version` carried as the JWT
  `sv` claim; **Settings → Sign out everywhere**
  (`POST /api/auth/revoke-sessions`) invalidates every session at once.
- **TOTP two-factor authentication**: setup/enable/disable in Settings
  (secret stored encrypted), two-step login when enabled.
- **Backup export/import** in Settings (`GET`/`POST /api/admin/backup`):
  config + token store as stored, restorable on a fresh install. The file
  contains decryption keys — treat it as a secret.
- **Grid view with thumbnails** for the file manager (persisted choice);
  Drive `thumbnailLink` is exposed as `thumbnail_url`.
- **Pool total** summary (used/limit/free) above the storage cards.
- `scripts/build-release.sh` cross-compiles release binaries
  (linux/amd64, linux/arm64, windows/amd64, darwin/arm64) with `SHA256SUMS`.

### Changed
- Audit log rotates at ~5 MB (`audit.log.1`, one generation kept) instead
  of growing without bound.

### Removed
- **Archive search** (panel search form and `GET /api/search`) removed.
- Internal design notes (`docs/zero-config-oauth-design.md`) removed from
  the repository.

## v1.2.0 — 2026-12-15

### Added
- Archive-wide **search** from the panel, verified against the archive subtree.
- **Preview** for images, video, audio, PDF, and text files, streamed inline.
- **Trash with undo**: delete now moves items to the Google Drive trash
  instead of destroying them; undo from the toast or restore later.
- **Audit log** (`credentials/audit.log`, `GET /api/admin/audit`) recording
  logins, uploads, deletes, and restores.
- **Docker image** (`Dockerfile`) running as an unprivileged user with a
  healthcheck; data lives on the `/data` volume.
- Folder listings over 10,000 items now say so instead of truncating silently.

### Security
- Admin session moved to an **HttpOnly cookie**; the panel JavaScript never
  sees the token (no more `localStorage`). Bearer auth still works for API
  clients. New `POST /api/auth/logout` and `GET /api/auth/me`.
- The systemd unit runs as a **dedicated `xarchive` user** with extra
  sandboxing (`ProtectHome`, `PrivateDevices`, `UMask=0077`, …).
- **Fail-fast startup**: corrupt config, an undecryptable `client_secret`, or
  secrets that cannot be persisted abort startup instead of silently
  falling back to ephemeral keys.
- OAuth state, PKCE verifier, and CSP nonce randomness errors are checked.
- Corrupt token store is reported loudly and never overwritten.

### Reliability
- Parallel uploads **reserve quota** per account, so they spread across the
  pool instead of piling onto one cached quota and failing late.
- Uploads check **local disk space** before staging and fail early with 507.
- **Graceful shutdown** on SIGINT/SIGTERM drains in-flight transfers.
- Orphaned upload temp files are cleaned up at startup.
- `/api/health` reports pool state (`ok`/`degraded`, account count).

### Changed
- The admin panel is served at the root only (`/admin` paths removed).
- Error messages and logs are consistently in English.
- README rewritten; MIT license added.

## v1.1.0

- Previous release (see git history).
