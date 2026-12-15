# Changelog

## v1.3.2 — 2026-12-15

### Security
- **OAuth callback bound to the admin session**: the callback now requires
  a valid admin session, state/verifier cookies are HMAC-signed and bound
  to that session, the granted scope must include full Drive access, and
  account emails are lowercased — a third party can no longer inject
  their own Google account into the pool. Reconnect passes `login_hint`.
- **Step-up re-authentication (backend)**: password/credential changes,
  backup export/import, and TOTP enroll/disable require the current
  password or a fresh TOTP code (`403 step_up_required`), rate-limited.
- **Backup import hardening**: legacy backups without a
  `token_encryption_key`, short keys, plaintext secrets, weak bcrypt
  hashes, or records without Drive scope are rejected; trial loads mint
  no keys; import is mutex-serialized with rollback, and the session
  version becomes `max(current, backup)+1` so revoked sessions stay dead.
- **Trashed/root guards**: trashed files/ancestors are rejected for
  download/rename/delete/move (restore still works), the archive root
  cannot be deleted/renamed/moved, and move into an own descendant is
  rejected. Chunked uploads now reserve quota incrementally with disk
  checks and idle deadlines. Pool reloads no longer poison refresh
  tokens with a cancelled request context. Session and OAuth cookies
  are host-only.
- **Exact-origin CORS**: credentialed cross-origin trust is limited to
  `https://<APP_DOMAIN>`, `https://api.<APP_DOMAIN>` (`:8065` included),
  the exact configured `BACKEND_URL`/`AUTH_URL` origins, loopback at the
  exact configured port, and the exact same origin. Sibling subdomains
  and other localhost ports are no longer trusted. The CSP drops its
  subdomain wildcards the same way, and `APP_DOMAIN` values pasted with a
  scheme/port/path are normalised. See the trust model in the README.
- **Proxy headers are trusted only from loopback**: `X-Forwarded-For` /
  `X-Forwarded-Proto` from any other peer are stripped before routing, so
  rate-limit identity and the Secure-cookie/HSTS decisions cannot be
  spoofed by a remote client.
- **Rate limiting everywhere**: general write bucket, strict buckets for
  TOTP proof attempts, backup export/import, OAuth credential
  validation/storage, and settings changes/session revocation; limits sit
  after auth where possible, `429` carries `Retry-After`, and uploads are
  bounded to 3 concurrent transfers by a semaphore.
- **Request body caps** (`MaxBytesReader`) on every write endpoint;
  header/idle timeouts tightened while streaming transfers stay
  timeout-free.
- **Less unauthenticated disclosure**: `/api/health` returns only
  `{"status":"ok"}` without a valid admin session, and `/config.js` no
  longer reveals the admin username. API responses are `no-store`; HSTS
  is sent on HTTPS responses.
- **Step-up re-authentication UI**: sensitive actions that answer
  `403 step_up_required` prompt for the admin password and/or TOTP code
  and retry once with `step_up_password` / `step_up_totp`.
- The systemd unit keeps the install dir read-only
  (`ProtectSystem=strict`, state in `/var/lib/xarchive` as the only
  `ReadWritePaths` entry); Docker base images are pinned to exact patch
  releases and the healthcheck follows `$PORT`.

### Fixed
- **Logout/expiry clears the panel**: health banner and account emails,
  pool summary, quota cards, directory listing, audit entries, secrets in
  the DOM, the upload queue and all modals are reset on sign-out, session
  expiry, revocation and backup import; stale async responses can no
  longer repaint them afterwards.
- **Modal stack**: confirm/step-up dialogs open over Settings/wizard
  correctly — Escape and backdrop clicks act only on the top modal,
  closing the preview backdrop stops media playback, and focus returns to
  the dialog underneath.
- **Settings storage cap** no longer drifts on save: an untouched cap
  field resends the exact original bytes instead of the rounded GiB
  display value.
- Storage cards/pool summary can no longer render `NaN` percentages;
  secrets are cleared from the DOM when their dialog closes; reconnect
  preselects the dead account via `login_hint`.
- `scripts/build.sh` stamps `internal/app.Version` (it previously wrote a
  nonexistent `main.version`); `scripts/build-release.sh` gates on
  `go vet` + `go test` and cleans staging dirs via a trap even on
  failure.
- Static assets carry `Cache-Control` + `ETag` revalidation; `[::1]`
  loopback hosts are recognised everywhere `127.0.0.1` is.

### Added
- **Audit log in Settings**: recent admin actions from
  `GET /api/admin/audit`, newest first, with a refresh button.

## v1.3.1 — 2026-12-15

### Fixed
- **Download tickets can no longer act as admin sessions.** A single-file
  ticket is rejected by every admin endpoint and, however it is presented,
  only downloads its own file; a stale session cookie no longer blocks a
  valid ticket.
- **TOTP hardening**: codes cannot be replayed (the last accepted counter
  is persisted), brute-forcing the code is rate-limited even with the
  correct password, and weak client-supplied secrets are rejected.
- **Backup import** validates the whole backup before touching disk
  (required keys, decryptability with the backup's own keys, trial config
  load), rolls back on any failure, and revokes all pre-restore sessions.
- Changing the admin password or username revokes other sessions.
- Account connect/reconnect/remove clears stale pool caches; ancestry
  checks follow all parents and never cache error verdicts; the lookup
  negative cache works.
- OAuth callback fails instead of saving an unidentified account when the
  email or refresh token is missing.
- A corrupt `session_version` in the config is a startup error instead of
  silently resurrecting revoked sessions.

### Removed
- **Grid view** (LIST/GRID toggle and thumbnails); the file manager is
  list-only again.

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
  (linux/amd64, linux/arm64, darwin/arm64) with `SHA256SUMS`.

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
