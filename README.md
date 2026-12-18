# XArcVault

**Pool many Google Drive accounts into one storage pool, managed from a single web panel.**

XArcVault is a self-hosted admin panel for a pool of Google Drive accounts:
upload files, browse folders, download with range support, monitor
per-account quota, and connect or disconnect accounts — all from one page.
It ships as a single lightweight Go binary (about 10–20 MB of RAM) with a
vanilla HTML/CSS/JS frontend. No database, no build step for the frontend.

Every page requires the admin login; there is no public or viewer mode.
Opening the panel shows a plain, centered login page first — the
dashboard (file manager and storage pool) appears only after signing in.
The interface uses a quiet dossier style (serif headline, mono labels,
pill controls) with a light/dark theme slider whose choice is remembered;
the first visit follows your system preference. Everything is served
locally — no CDN, no external fonts.

## Screenshots

**Login** — a plain, centered sign-in page; nothing else is reachable
before authentication

![XArcVault login](docs/screenshot-login.jpg)

**Dashboard** — upload, organize, and connect accounts

![XArcVault dashboard](docs/screenshot.jpg)

**File manager** — preview, rename, move, delete with undo

![XArcVault file manager](docs/screenshot-files.jpg)

**Storage pool** — per-account quota across the pooled Drives

![XArcVault storage pool](docs/screenshot-storage.jpg)

## Features

- **Automatic upload routing** — multi-file and whole-folder uploads are
  queued and sent to the account with the most free space.
- **File manager** — browse folders,
  **preview** images/video/audio/PDF/text inline, download files (range
  requests, so video seeking works), rename, move, create folders, and delete
  to the Drive trash with undo.
- **Per-account quota and health** — usage, storage caps, and a pool total for
  every pooled account. An account whose Google grant dies (revoked or
  expired) is flagged **Reconnect required** with a banner and a one-click
  reconnect, instead of failing uploads mysteriously.
- **Two-factor authentication** — optional TOTP (authenticator app) on top of
  the admin password, plus **Sign out everywhere** to revoke all sessions.
- **Backup export/import** — download config + connected accounts from
  Settings and restore them on a fresh install.
- **Connect accounts with Google OAuth** — guided setup wizard, PKCE, and
  grant revocation when an account is disconnected. Files on a disconnected
  account are not deleted.
- **Light/dark theme** — a slider in the header switches themes; the
  choice is remembered across visits and the first visit follows the
  system preference, with no flash of the wrong theme.
- **At a glance** — a small pill shows the server's RAM use while signed in.
- **Settings panel** — root folder, quota cap, admin credentials, and OAuth
  credentials can be changed live, without a restart.
- **Hardened by default** — bcrypt passwords, HttpOnly-cookie JWT sessions
  (revocable), optional TOTP 2FA, per-endpoint rate limiting (strict buckets
  for TOTP, backup, OAuth validation and settings), request body caps,
  encrypted secret storage, a size-capped rotating audit log (viewable in
  Settings, collapsed to the newest 5 with See more, auth entries show
  the client IP, clearable from Settings), exact-origin CORS, HSTS and strict security headers, and file
  access limited to the archive folder subtree. Corrupt config or
  unpersistable secrets abort startup instead of running degraded.

## Requirements

- A Linux VPS (Debian 12+ or Ubuntu 22.04+, 512 MB RAM is enough), or
  macOS (Apple silicon) for local use. **Windows is not supported**:
  there are no Windows release builds, and Windows support was
  explicitly dropped — run XArcVault on Linux (a VPS, Docker, or WSL2
  with a Linux filesystem) instead
- Go 1.26+ to build from source
- A Google account with a Drive folder to use as the archive root
  (a regular folder or a Shared Drive)
- A domain with HTTPS is recommended for remote access; for local use,
  `localhost` works out of the box

## Quick start

```bash
git clone https://github.com/iopsa/XArcVault.git
cd XArcVault
go build -o xarcvault .

cp oauth_config.example.json oauth_config.json
APP_DOMAIN=panel.example.com ./xarcvault
```

Then open `http://localhost:3098` and log in with the
default password `ChangeMe` (login is password-only, no username) — the panel forces a password change in Settings before anything else works
(or beforehand with `./xarcvault set-password`). The app binds to
`127.0.0.1:3098` by default, so for remote access put it behind your HTTPS
setup of choice and point your domain at it. Any host under `APP_DOMAIN`
(the apex or any subdomain) may serve the panel same-origin; other hosts
get `403`. Cross-origin (credentialed CORS) trust is stricter — see the
trust model under Security. `APP_DOMAIN` should be a bare domain
(e.g. `vault.your-domain.tld`); a pasted scheme/port/path is
normalised away. Replace the `panel.example.com` placeholder above
with your real domain: `example.com` (and its subdomains) is a
reserved placeholder that is **never trusted** — with it unset or
left as the placeholder, only loopback hosts may open the panel.

### Release tarball install (systemd)

Release tarballs (`xarcvault-<version>-linux-amd64.tar.gz`,
`...-linux-arm64.tar.gz`, `...-darwin-arm64.tar.gz`; no Windows
builds) are self-contained: the binary, `static/`, the systemd unit
under `deploy/`, the build scripts under `scripts/`, and the docs.
Verify the download against the release `SHA256SUMS`, then install
the binary and `static/` to `/opt/xarcvault`, create the dedicated
user and the state directory, and enable the unit:

```bash
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf xarcvault-<version>-linux-amd64.tar.gz
sudo useradd --system --home /opt/xarcvault --shell /usr/sbin/nologin xarcvault
sudo install -d -o root -g root -m 0755 /opt/xarcvault
sudo install -o root -g root -m 0755 xarcvault /opt/xarcvault/xarcvault
sudo cp -r static /opt/xarcvault/static
sudo chown -R root:root /opt/xarcvault
sudo chmod -R a+rX /opt/xarcvault
sudo install -d -o xarcvault -g xarcvault -m 0700 /var/lib/xarcvault
# Edit APP_DOMAIN (and PORT/BACKEND_URL/AUTH_URL if needed) in the
# unit first, then install and enable it:
sudo install -o root -g root -m 0644 deploy/xarcvault.service /etc/systemd/system/xarcvault.service
sudo systemctl daemon-reload
sudo systemctl enable --now xarcvault
sudo systemctl status xarcvault   # must be active; journalctl -u xarcvault on failure
```

Then open the panel and set the admin password if this is a fresh
install: stop the service, run
`sudo -u xarcvault CONFIG_PATH=/var/lib/xarcvault/oauth_config.json /opt/xarcvault/xarcvault set-password`,
and start it again. Upgrading from a tarball is the same install
step over the old binary + `static/` (state in `/var/lib/xarcvault`
is untouched), followed by `sudo systemctl restart xarcvault` —
read [Upgrading](#upgrading) first when crossing a version with
breaking changes.

From a source checkout the same layout applies: build with
`./scripts/build.sh`, copy the binary and `static/` to
`/opt/xarcvault` as above, and install `deploy/xarcvault.service`
the same way.

The unit keeps `/opt/xarcvault` (binary + `static/`) read-only for the
service (`ProtectSystem=strict`); writable state (`oauth_config.json`,
`credentials/`) lives in the systemd state directory `/var/lib/xarcvault`,
the only `ReadWritePaths` entry.

The server holds advisory instance locks for its lifetime — one on the
config file, one on the credentials directory — so a second server
(even with a different config sharing the same `credentials/`), or
`set-password` against a running server, fails with "stop the server
first" instead of interleaving writes. Lock paths are canonicalised
(symlinks resolved, base name case-folded), so alternate spellings of
the same config still collide. **Read-only state directory:** an
existing lock file is opened read-only and locked for real (Unix);
only if a lock file cannot be created because the directory is
read-only does the server warn and continue *only* when the
configuration is already complete
(secret/token keys and an admin password present — nothing to mint);
an incomplete config in a read-only directory still refuses to start,
and a lock held by another process is always fatal. Continuing
without a lock means concurrent `set-password`/second-server runs are
no longer excluded, and any write (settings, TOTP counter, token
refresh) will fail loudly until the directory is writable again.

**Migrating an install that kept state in `/opt/xarcvault`** — do this
by hand before enabling the new unit, and stop at the first failure.
Do not start the service against a half-moved state directory: it would
mint fresh secret keys and orphan every stored OAuth token. The
`test` checks fail loudly on purpose — a missing source file or a
destination that already exists means "look before you move", not
"overwrite and hope":

```bash
sudo systemctl stop xarcvault
sudo test -f /opt/xarcvault/oauth_config.json
sudo test -d /opt/xarcvault/credentials
sudo test ! -e /var/lib/xarcvault/oauth_config.json
sudo test ! -e /var/lib/xarcvault/credentials
sudo install -d -o xarcvault -g xarcvault -m 0700 /var/lib/xarcvault
sudo mv /opt/xarcvault/oauth_config.json /var/lib/xarcvault/
sudo mv /opt/xarcvault/credentials /var/lib/xarcvault/
sudo chown -R xarcvault:xarcvault /var/lib/xarcvault
sudo test -f /var/lib/xarcvault/oauth_config.json
sudo test -d /var/lib/xarcvault/credentials
sudo systemctl daemon-reload && sudo systemctl enable --now xarcvault
sudo systemctl status xarcvault   # must be active; journalctl -u xarcvault on failure
```

Fresh installs skip the migration: the service creates its config and
credentials under `/var/lib/xarcvault` on first start.

**`ADMIN_DOMAIN_ONLY` is no longer set in the unit.** An environment
value overrides the Settings-panel checkbox and locks it (env-locked
settings neither take effect nor persist from the panel), so the old
unit's `ADMIN_DOMAIN_ONLY=0` silently forced domain-only mode off no
matter what the panel said. Leave it unset to let `oauth_config.json` /
the panel decide; add `Environment=ADMIN_DOMAIN_ONLY=1` only to force
the restriction on regardless of the panel (and make sure domain
access works first, or you lock yourself out of loopback). Migration
warning: if the panel checkbox was ticked while the old `=0` masked
it, removing the env lets the stored `true` take effect on the next
start and loopback panel access stops working — check the checkbox
(or `admin_domain_only` in the config) before restarting.

Or with Docker (config and credentials persist on the `/data` volume;
`.dockerignore` keeps `oauth_config.json`, `oauth_tokens.json`,
`credentials/`, `*.bak` files and `*backup*.json` exports out of the
build context so secrets are never baked into an image):

```bash
docker build -t xarcvault .
docker run -d --name xarcvault -p 127.0.0.1:3098:3098 \
  -e APP_DOMAIN=panel.example.com -v xarcvault-data:/data xarcvault
```

## Upgrading

General rules: back up first (Settings → backup export, plus a copy
of `oauth_config.json`, `oauth_tokens.json` and `credentials/` from
the state directory), stop the service, replace the binary and
`static/` together (never one without the other — the panel and API
version-check each other through behaviour, not a handshake), then
start and check `journalctl -u xarcvault`. Downgrading across a
breaking change below is not supported: restore the backup instead.

### Renamed from XArchive to XArcVault (unreleased)

The project, binary, systemd unit, system user, and install/state
paths were renamed from `xarchive` to `xarcvault`
(`/opt/xarcvault`, `/var/lib/xarcvault`, `deploy/xarcvault.service`).
State file names and formats (`oauth_config.json`, `credentials/`,
backup contents) are unchanged. To migrate an existing systemd
install: back up first, stop and disable the old unit, move the
install and state directories, rename the system user (or create
`xarcvault` and `chown` the state directory), install the new unit
with your `APP_DOMAIN`, then enable it and check
`journalctl -u xarcvault`:

```bash
sudo systemctl disable --now xarchive
sudo mv /opt/xarchive /opt/xarcvault
sudo mv /var/lib/xarchive /var/lib/xarcvault
sudo usermod -l xarcvault -d /opt/xarcvault xarchive
sudo groupmod -n xarcvault xarchive
sudo chown -R xarcvault:xarcvault /var/lib/xarcvault
# install the new binary + static/ and deploy/xarcvault.service as
# in the tarball install above, then:
sudo systemctl daemon-reload && sudo systemctl enable --now xarcvault
```

The session cookie was renamed too (`xarcvault_session`), so
everyone is logged out once after upgrading. New TOTP enrolments
show issuer `XArcVault`; existing authenticator entries keep their
old `XArchive` label and keep working. Backup exports are now named
`xarcvault-backup-<date>.json` (old exports still import), and
`XARCHIVE_DEBUG=1` is still honoured alongside `XARCVAULT_DEBUG=1`.

### Upgrading to v1.4.0 (from v1.3.2 or earlier)

v1.4.0 is a hardening release; the breaking/operator-visible
changes accumulated through v1.3.2–v1.4.0 are:

- **Backup strictness.** Backup import/export now refuse backups
  and stored state that older versions accepted: legacy backups
  without a `token_encryption_key` (or with a short key, plaintext
  secrets, weak bcrypt hashes, or token records without Drive
  scope) are rejected; duplicate/case-variant secret keys inside
  the config, token records or service-account credentials are
  refused instead of being installed verbatim; a service account
  whose `client_email` is padded/uppercase or overlong, an invalid
  token-store key, or a non-Google `client_id` makes export refuse
  with a message naming the stored file to fix. Fix the named
  value and export again — do not hand-edit a backup to bypass the
  checks. Trial loads mint no keys, and import keeps the session
  version at `max(current, backup)+1`, so sessions revoked before
  the backup stay revoked after a restore.
- **Step-up re-authentication.** Sensitive actions — password or
  OAuth credential changes, backup export/import, TOTP
  enroll/disable, account deletion, session revocation — require a
  fresh password and/or TOTP proof beyond the session cookie
  (`403 step_up_required`; the panel prompts and retries). API
  clients must send `step_up_password` / `step_up_totp` in the JSON
  body, or the `X-Step-Up-Password-B64` / `X-Step-Up-Totp` headers
  for bodyless requests. A stolen session alone can no longer
  perform these actions, and repeated wrong proofs are
  rate-limited.
- **Host-only session cookie.** The session (and OAuth) cookies
  carry no `Domain` attribute: a cookie set by one host is not
  sent to another. If `BACKEND_URL` and `AUTH_URL` point at
  different hosts, uploads/API calls will answer `401` — keep both
  on the same host or leave both empty for single-origin use.
  Credentialed CORS is likewise exact-origin only (apex, the
  configured backend/auth origins, loopback at `PORT`);
  `api.<APP_DOMAIN>` is trusted only when actually configured as
  `BACKEND_URL`/`AUTH_URL`, never by default. Sibling subdomains
  and other localhost ports are not trusted, and proxy headers
  (`X-Forwarded-For`/`-Proto`) are honoured only from a loopback
  peer.
- **systemd state directory.** The unit runs with
  `ProtectSystem=strict`: `/opt/xarcvault` (binary + `static/`) is
  read-only for the service and all writable state
  (`oauth_config.json`, `oauth_tokens.json`, `credentials/`) lives
  in `/var/lib/xarcvault` (`StateDirectory=xarcvault`, mode `0700`,
  the only `ReadWritePaths` entry). Installs that kept state in
  `/opt/xarcvault` must move it by hand before enabling the new
  unit — see the migration steps in
  [Quick start](#quick-start); starting against a half-moved state
  directory mints fresh secret keys and orphans every stored
  token. The unit also no longer sets `ADMIN_DOMAIN_ONLY=0` (it
  silently overrode the Settings checkbox): if that checkbox was
  ticked while the old unit masked it, a stored
  `admin_domain_only: true` takes effect on the next start and
  loopback access stops working — check it before restarting.
- **No Windows builds.** Release tarballs are linux/amd64,
  linux/arm64 and darwin/arm64 only; Windows support is dropped
  (see [Requirements](#requirements)).

## Configuration

`oauth_config.json` holds the runtime configuration. Most fields can also
be edited later from the Settings panel.

| Field | Description |
|---|---|
| `root_folder_id` | ID of the Drive folder the archive is rooted at |
| `client_id` / `client_secret` | Google OAuth client credentials |
| `redirect_uri` | OAuth callback URL, must match Google Cloud exactly |
| `admin_username` | Legacy field kept for config/backup compatibility; login is password-only and ignores it |
| `admin_domain_only` | `true` blocks localhost access to the panel |
| `primary_download_account` | Preferred account for downloads (optional) |
| `secret_key` / `token_encryption_key` | Leave empty — generated on first run |

Do not fill in `admin_password_hash` by hand; use `./xarcvault set-password`.

### Environment variables

Every variable the server reads, with its default when unset (a
whitespace-only value counts as unset; invalid values abort startup
with an error naming the variable). Settings overridden by an
environment variable (`BACKEND_URL`, `AUTH_URL`,
`ADMIN_DOMAIN_ONLY`, `ACCOUNT_STORAGE_CAP_BYTES`) are shown
disabled and labelled in the panel; unset the variable and restart
to edit them there. The Docker image presets `BASE_DIR=/app`,
`CONFIG_PATH=/data/oauth_config.json`,
`CREDENTIALS_DIR=/data/credentials`, `BIND_ADDR=0.0.0.0` and
`PORT=3098`; the systemd unit presets `PORT=3098`,
`APP_DOMAIN=example.com` (placeholder — edit this; it is never
trusted, so only loopback works until you set a real domain),
`BASE_DIR=/opt/xarcvault`,
`CONFIG_PATH=/var/lib/xarcvault/oauth_config.json` and
`CREDENTIALS_DIR=/var/lib/xarcvault/credentials`.

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3098` | Listen port (1–65535) |
| `BIND_ADDR` | `127.0.0.1` | Listen address (IP, IPv6 with optional `%zone`, or hostname); loopback by default — put a reverse proxy in front for remote access |
| `APP_DOMAIN` | `example.com` (reserved placeholder hosts — `example.com/.org/.net`, `.example` — are never trusted) | Parent domain; the apex or any subdomain may serve the panel same-origin, other hosts get `403`. Unset/placeholder = loopback hosts only. A pasted scheme/port/path is normalised away |
| `TRUST_CF_CONNECTING_IP` | unset (off) | `1` (boolean: `1/true/yes/on/y/t/enabled` or `0/false/no/off/n/f/disabled`) trusts `CF-Connecting-IP` from a loopback peer as the client identity (rate limits, audit). Enable **only** behind Cloudflare Tunnel / a Cloudflare-fronted proxy that overwrites the header; a generic nginx/Caddy proxy forwards a client-supplied value verbatim, so with this off the header is stripped and the rightmost `X-Forwarded-For` entry is used instead |
| `ADMIN_DOMAIN_ONLY` | unset (config/panel decide, default off) | a true boolean (`1/true/yes/on/y/t/enabled`; false: `0/false/no/off/n/f/disabled`) blocks loopback panel access; when set it overrides and locks the Settings checkbox |
| `BASE_DIR` | Directory of the binary if `static/` sits beside it, else the working directory | Install directory holding `static/` |
| `CONFIG_PATH` | `oauth_config.json` (working directory) | Path to the config file |
| `CREDENTIALS_DIR` | `$BASE_DIR/credentials` | Directory holding service-account JSON files |
| `UPLOAD_TMP_DIR` | `/tmp` | Local staging directory for uploads in flight |
| `MAX_UPLOAD_BYTES` | `17179869184` (16 GiB) | Per-file upload limit; must be a positive integer |
| `ACCOUNT_STORAGE_CAP_BYTES` | `13958643712` (13 GiB) | Per-account storage cap for upload routing; `0` = unlimited (real Google quota). Overrides the config value |
| `BACKEND_URL` | empty (page origin) | Exact origin for upload/download; also editable in Settings |
| `AUTH_URL` | empty (page origin) | Exact origin for login/API; also editable in Settings |
| `TOKEN_ENCRYPTION_KEY` | unset (generated into the config on first run) | Encrypts stored OAuth tokens/client secret; use at least 32 characters (backups require it). Changing it makes stored tokens undecryptable |
| `XARCVAULT_DEBUG` | unset (off) | `1` logs login attempt diagnostics (password length, match result — never the password) |

`BACKEND_URL` / `AUTH_URL` name the exact origins used for
upload/download and login/API; leave both empty for single-origin
use. If you set them, keep them on the **same host**: the session
cookie is host-only, so a cookie set by the auth host is not sent
to a different backend host. Placeholder values naming a reserved
example domain (`example.com`/`.org`/`.net` or a subdomain) are
never trusted: they earn no CORS/CSP grant and the panel falls
back to its own origin until a real origin is configured.

## Google OAuth setup

The easiest path is the built-in wizard: log in, open **Settings**, and
launch the setup wizard. It walks you through creating a Google Cloud
OAuth client, prefills the redirect URI, and validates the credentials
against Google before saving them.

Manually, the short version is:

1. Create a Google Cloud project and enable the **Google Drive API**.
2. Configure the OAuth consent screen. Keeping it in **Testing** mode and
   adding your accounts as test users (up to 100) avoids Google's
   verification process.
3. Create an OAuth client of type **Web application** and register the
   redirect URI `https://example.com/api/auth/google/callback` — it must
   match exactly, including scheme and case.
4. Put the client ID and secret into the Settings panel or
   `oauth_config.json`, then use **Connect Drive** to add accounts.

Note that pooling requires full Drive scope, so each connected account
grants access to its whole Drive, not just the archive folder. Only connect
accounts you control.

## Access modes

| Mode | URL | Notes |
|---|---|---|
| Local | `http://localhost:3098` | No domain needed (`127.0.0.1` / `[::1]` at the same port work too) |
| Domain | `https://example.com` | Apex recommended; any subdomain of `APP_DOMAIN` may serve the panel same-origin |
| Domain only | same as above | Enable the restriction in Settings to block localhost |

## CLI

| Command | Purpose |
|---|---|
| `./xarcvault` | Run the server |
| `./xarcvault set-password` | Set the admin password (prompted, min. 8 characters; `--clear-totp` / `--clear-client-secret` optional, a password argument starting with `-` goes after `--`) |
| `./xarcvault --help` | Show CLI usage (also `-h`) |
| `./xarcvault --version` | Print the version |
| `go build -o xarcvault .` | Build from source |
| `./scripts/build.sh` | Production build (static, stripped) |
| `./scripts/build-release.sh` | Release tarballs (binary + `static/` + `deploy/` + `scripts/` + docs) for linux/amd64, linux/arm64, darwin/arm64 into `dist/` with `SHA256SUMS`; no Windows builds |

## Security

### Trust model

- **Exact-origin CORS.** Credentialed cross-origin calls are trusted only
  from these exact browser origins: `https://<APP_DOMAIN>`, the exact
  configured `BACKEND_URL` / `AUTH_URL` origins (so
  `https://api.<APP_DOMAIN>` counts only when you actually configured
  it there — there is no default `api.` trust), the panel on loopback at
  the exact configured `PORT` (`http://localhost:3098`,
  `http://127.0.0.1:3098`, `http://[::1]:3098`), and the exact same origin
  as the request. Sibling subdomains (`https://anything.example.com`) and
  other localhost ports are **not** trusted: another site running there
  must not be able to spend the admin session cookie. Serve the panel from
  the apex (or loopback) if you split panel and API hosts.
- **Host-only session cookie.** The login cookie carries no `Domain`
  attribute, so it is sent only to the host that set it. Keep
  `BACKEND_URL` and `AUTH_URL` on one host (or both empty).
- **Loopback proxy trust.** `X-Forwarded-For` (rate-limit identity) and
  `X-Forwarded-Proto` (Secure cookie / HSTS) are honoured **only** when
  the direct peer is loopback — i.e. your reverse proxy runs on the same
  host and connects to `127.0.0.1:3098`, and only the rightmost
  `X-Forwarded-For` entry (the one your proxy appended) is used. From
  any other peer those headers are stripped, so they cannot be spoofed.
  `CF-Connecting-IP` is stricter still: it is honoured only with
  `TRUST_CF_CONNECTING_IP=1`, which you should set **only** behind
  Cloudflare Tunnel (or another Cloudflare-fronted proxy) where
  Cloudflare overwrites the header. Behind nginx/Caddy, leave it off —
  those proxies forward a client-supplied `CF-Connecting-IP` verbatim
  unless you strip it (`proxy_set_header CF-Connecting-IP "";` in
  nginx; `header_up -Cf-Connecting-Ip` in Caddy) — and the app strips
  it itself while the flag is off. A proxy on another host (or a
  Docker bridge gateway) is therefore treated as a single client: rate
  limits share one bucket and HTTPS must be terminated where the app can
  see it, or the `Secure` flag will not be set. Prefer host networking /
  a loopback proxy.
- **Rate limits & body caps.** Login 5 failures/15 min; reads 120/min;
  general writes 240/min; downloads 60/min; strict buckets for TOTP proof
  attempts (10 failures/15 min), backup export/import (10/hour), OAuth
  credential validation/storage (20/15 min) and settings changes / session
  revocation (30/15 min). Authenticated limits apply after auth. Uploads
  additionally allow at most 3 concurrent transfers. JSON/form bodies are
  capped at 1 MiB (backup import 6 MiB, uploads at `MAX_UPLOAD_BYTES`).
  There is no whole-request read/write timeout, so large transfers are
  never cut mid-stream; header timeouts and the caps above bound abuse.
- **Minimal unauthenticated surface.** `/api/health` answers only
  `{"status":"ok"}` unless the request carries a valid admin session
  (then it includes pool detail), and `/config.js` no longer discloses
  the admin username. API responses are `Cache-Control: no-store`; HSTS
  is sent on HTTPS responses.
- **Step-up re-authentication.** Sensitive actions (password or OAuth
  credential changes, backup export/import, TOTP enroll/disable, and
  any endpoint the server marks sensitive) demand a fresh proof beyond
  the session cookie: the server answers `403 step_up_required` and
  the panel prompts, then retries with `step_up_password` /
  `step_up_totp` in the JSON body (or, for bodyless requests, the
  `X-Step-Up-Password-B64` header — base64 of the password's UTF-8
  bytes, so non-ASCII passwords survive header transport — and
  `X-Step-Up-Totp`; API clients can do the same, and the legacy raw
  `X-Step-Up-Password` header is still accepted). Depending on the
  action the server may accept either proof, require the password
  only (TOTP enrollment), or require
  **both** the password and a TOTP code; the prompt shows exactly the
  fields required and refuses to submit a missing factor. A wrong
  proof (`403 step_up_failed`) re-prompts in place — up to 3 prompts,
  with a fresh TOTP code each time (codes are replay-protected and a
  used code is consumed) — instead of failing the whole action;
  cancelling aborts the action. Repeated failures are rate-limited
  (`429 step_up_rate_limited`).
- **Settings compare-and-swap.** The settings form echoes the
  version/etag it was loaded with (`If-Match` plus
  `settings_version`/`version`/`etag` fields); if the settings changed
  concurrently the save is rejected with `409 settings_conflict`
  instead of silently overwriting the other change, and the panel
  offers to reload the current values.
- **OAuth completion signal.** The Google callback page posts
  `archive-oauth-complete` back to the panel, which accepts it only
  from the configured redirect/auth/panel origins (never `*`). If that
  message is ever missed (split panel/auth hosts), the panel also
  refreshes the storage view when the OAuth popup closes, so a
  connected account still appears without a manual reload.
- **Upload backoff.** An upload rejected with `429` (concurrency
  semaphore / rate limit — rejected before processing, so resending
  cannot duplicate the file) is retried automatically with
  `Retry-After`-aware exponential backoff; other failures are not
  auto-retried because the server may already have stored the file.
  Signing out aborts the in-flight upload and clears the queue,
  toasts, banners and every trace of the session from the page.

- Always serve the panel over **HTTPS** when it is reachable remotely.
- `oauth_config.json` and `credentials/` contain secrets — never commit or
  share them. OAuth tokens and the client secret are encrypted at rest with
  AES-256-GCM; back up `token_encryption_key` together with the token file,
  or the stored secrets cannot be decrypted after a restore.
- The server binds to loopback by default. Do not expose the port directly
  to the internet.
- Deleting from the panel moves items to the Google Drive trash; undo from
  the toast or restore later from Drive. Permanent deletion happens only
  when the trash is emptied in Drive.
- Changing `secret_key` invalidates all active login sessions. **Settings →
  Sign out everywhere** does the same without touching the key.
- **Two-factor authentication** (Settings → Security): add the shown secret
  to any authenticator app and verify a code to enable. Lost the
  authenticator? Stop the server, delete the `totp_secret` key from
  `oauth_config.json`, and start it again — that disables 2FA (manual
  recovery; anyone with file access already owns the install).
- **Backup files are secrets.** A Settings backup contains the keys that
  decrypt every stored token, which is what makes restore work on a fresh
  install. Export offers optional passphrase encryption (argon2id +
  AES-256-GCM, 12+ characters) — prefer it. Plaintext backups still
  import. Store backups like a password and never commit or share them.
  Importing replaces the current config and accounts and signs you out;
  a crash mid-import is recovered from a journal on next startup.

## Architecture

- `main.go` — thin entry point; everything else lives in `internal/app/`
- `internal/app/config` — environment and `oauth_config.json` handling
- `internal/app/crypto` — JWT sessions, bcrypt, secret encryption
- `internal/app/drive` — account pool, quota, caching, token storage
- `internal/app/handlers` — HTTP endpoints (auth, files, upload, download,
  settings, OAuth wizard)
- `internal/app/middleware` — exact-origin CORS, security headers, host
  check, auth, rate limiting
- `static/` — the single-page frontend (`index.html`, `app.js`, `style.css`,
  `theme-init.js`, and the bundled Ubuntu font under `static/fonts/`)

Uploads are staged on local disk, then sent to Drive with a resumable
upload. Downloads are streamed through the server with range support.
Tests live next to the code they cover; run them with `go test ./...`.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `403 Access denied` | Host is not under `APP_DOMAIN` and not localhost, or domain-only mode is on |
| Login always rejected | Wrong password (fresh installs start with `ChangeMe`), or domain-only mode blocks this host |
| OAuth redirect error | `redirect_uri` does not match the one registered in Google Cloud exactly |
| Wizard rejects the credentials | Wrong client ID/secret pair, or the client is not a Web application |
| Upload fails with "storage full" | Raise the per-account cap in Settings or connect another account |
| New file does not appear | Listing cache — wait about 30 seconds and reload |
| "Reconnect required" banner | That account's Google grant was revoked/expired — click Reconnect (the account is preselected via `login_hint`) and sign in with that account again |
| Panel loads but API calls fail cross-origin | The panel origin is not in the exact-origin CORS list — serve it from the apex or loopback at `PORT`, and check `BACKEND_URL`/`AUTH_URL` |
| `429 Too many requests` | A rate-limit bucket is exhausted (see trust model); wait for the `Retry-After` window. Uploads retry `429` automatically with backoff |
| Settings save says "changed elsewhere" | The settings were modified after the form was loaded (`409 settings_conflict`); reload the settings and re-apply your edit |
| Loopback panel stopped working after a unit upgrade | The old unit forced `ADMIN_DOMAIN_ONLY=0`; a stored `admin_domain_only: true` now takes effect — use the domain, or set it to `false` in the config |
| Uploads return `401` only via `BACKEND_URL` | `BACKEND_URL` and `AUTH_URL` are on different hosts, so the host-only session cookie is not sent — use one host |
| Locked out by 2FA | Delete `totp_secret` from `oauth_config.json` and restart (see Security) |

## License

[MIT](LICENSE)
