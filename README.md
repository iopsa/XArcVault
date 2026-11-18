# XArchive

**A web panel that pools many Google Drive accounts into one storage pool.**

XArchive is an administration interface for managing a pool of Google Drive
accounts: upload files, browse folder contents, monitor per-account quota, add
accounts via Google login, and delete files — all from a single web page. It is
built as a **single lightweight Go binary** (RAM ~10–20 MB), a replacement for
the old Node.js app with the same feature set plus a new **Settings panel** for
changing configuration without a restart.

The app is a **full admin panel with no viewer mode** — every page requires the
admin login. You can open it from a domain host or from localhost, and you can
optionally restrict it to the domain only.

---

## Table of contents

- [Features](#features)
- [What you need](#what-you-need)
- [Step-by-step installation](#step-by-step-installation)
- [Access modes](#access-modes)
- [Settings panel](#settings-panel)
- [CLI commands](#cli-commands)
- [Troubleshooting](#troubleshooting)
- [Security](#security)
- [Architecture & development](#architecture--development)

---

## Features

- **Multi-file / whole-folder uploads** — files enter a queue, then are
  automatically routed to the Drive account with the most free space.
- **Folder browsing** — view folder contents, navigate in and out, and download
  files (range requests supported, so video seeking works).
- **Per-account quota** — monitor usage and storage caps for each account.
- **Add Drive accounts via Google (OAuth)** — accounts can be disconnected at
  any time; files on the account's Drive are not deleted.
- **Delete files** from the pool.
- **Rename & move items** — change a file/folder name or move it to another
  folder inside the archive, from the row actions in the file manager.
- **Settings panel** — change the root folder, per-account quota, admin
  username/password, Google OAuth credentials, and endpoints from a form,
  **live without a restart**, saved automatically to the config file.
- **Guided OAuth setup** — the built-in wizard walks you through creating your
  own Google Cloud OAuth client, checks the format, and validates the
  credentials against Google before saving.
- **Secure login** — JWT token (120-minute expiry) + login attempt throttling.
- **Encrypted secret storage** — OAuth access/refresh tokens and the Google
  client secret are sealed with AES-256-GCM before they are written to disk.
- **Safer OAuth flow** — PKCE (S256) plus a state cookie, and Google grants are
  revoked when an account is disconnected.
- **Flexible access** — open the panel from a domain host or localhost, and
  optionally block localhost/IP with one setting.

---

## What you need

1. **A Linux VPS** — Ubuntu 22.04+ or Debian 12+, at least 512 MB RAM.
2. **A domain** (recommended, not mandatory) — with a DNS A record pointing to
   your VPS's public IP. Any host under it works for the admin panel:
   - `https://example.com/admin` (the apex domain), or
   - `https://anything.example.com/admin` (any subdomain).

   Without a domain, the panel is reachable at `http://localhost:3098/admin` or
   `http://<VPS_IP>:3098/admin`.
3. **A Google Cloud project + OAuth client** — free, takes about 5 minutes (see
   [Step 2](#step-2--create-an-oauth-client-in-google-cloud)).
4. **One Google Drive folder** — the "root" where all archived files are stored
   (a personal folder or a Shared Drive).
5. **Go 1.22+** — *or* just download the binary from the
   [Releases](https://github.com/x-inu/XArchive/releases) page (no Go
   installation needed).

> A separate `api.` host is **optional**. It is only needed if you put an nginx
> proxy in front of the app for large uploads (see
> [Step 9](#step-9--optional-nginx-upload-proxy)). Without it, the app serves
> everything from the same host.

---

## Step-by-step installation

### Step 1 — Create the root folder in Google Drive

1. Open [drive.google.com](https://drive.google.com), create a new folder
   (e.g. `Archive`), or use an existing Shared Drive.
2. Open the folder and copy the **folder ID** from the URL:
   `https://drive.google.com/drive/folders/`**`1AbCdEfGhIjKlMnOpQrStUvWxYz`**
   → the ID is `1AbCdEfGhIjKlMnOpQrStUvWxYz`.

### Step 2 — Create an OAuth client in Google Cloud

> The OAuth client lets the **Connect Drive** button request access to your
> Google accounts. You only need to do this **once**.

> **Shortcut:** after installing, open the panel, click **Settings**, then
> **Launch setup wizard** — the wizard shows these steps in the browser, prefills
> the redirect URI, and validates the credentials against Google before saving.
> The manual steps below are still useful if you prefer the console directly.

1. Open [console.cloud.google.com](https://console.cloud.google.com) and create
   a new project (e.g. `archive`), or use an existing one.
2. Go to **APIs & Services → Library** → search for **Google Drive API** →
   **Enable**.
3. Go to **APIs & Services → OAuth consent screen** → choose **External** →
   fill in the app name (e.g. `XArchive`) and your email → **Save**.
   - To avoid Google's verification process, keep the consent screen in
     **Testing** mode and add the emails of the accounts you will use as
     **test users** (max 100 users).
4. Go to **APIs & Services → Credentials** → **Create Credentials → OAuth
   client ID** → type **Web application**.
   - **Authorized redirect URI**: enter
     `https://example.com/api/auth/google/callback`
     (use any host under your domain — it must match **exactly**, including
     upper/lowercase).
   - Click **Create** — the **Client ID** and **Client Secret** appear. Copy
     both.

### Step 3 — Install XArchive on the VPS

```bash
# Option A: from source (needs Go 1.22+)
sudo apt update && sudo apt install -y git golang-go   # example for Debian/Ubuntu
cd /opt
sudo git clone https://github.com/x-inu/XArchive.git xarchive
cd xarchive
go build -o xarchive .

# Option B: use the release binary (no Go install)
cd /opt
sudo mkdir -p xarchive && cd xarchive
# download XArchive_1.1.0_linux_amd64.tar.gz from the Releases page, then:
sudo tar -xzf ~/XArchive_1.1.0_linux_amd64.tar.gz
sudo chmod +x xarchive
```

### Step 4 — Create the config file

```bash
cp oauth_config.example.json oauth_config.json
nano oauth_config.json
```

Fill in your data:

| Field | Value |
|---|---|
| `root_folder_id` | Folder ID from Step 1 |
| `client_id` | Client ID from Step 2 |
| `client_secret` | Client Secret from Step 2 |
| `redirect_uri` | The redirect URL you registered in Step 2 |
| `admin_username` | Admin login username (default `admin`) |
| `admin_domain_only` | `false` = allow domain + localhost; `true` = domain only |
| `secret_key` | **Leave empty** — generated automatically on first run |
| `token_encryption_key` | **Leave empty** — generated automatically on first run |

Do **not** fill in `admin_password_hash` manually — use the command in Step 5.

### Step 5 — Set the admin password

```bash
./xarchive set-password 'yourStrongPassword'
```

This command creates the password hash automatically and saves it to
`oauth_config.json` (safe, atomic). Minimum 8 characters.

### Step 6 — Try running it

```bash
APP_DOMAIN=example.com ./xarchive
```

Wait for the line `GDrive Pooling Admin Backend (Go) running on
127.0.0.1:3098`. Then open the panel in a browser:

- `http://localhost:3098/admin` or `http://<VPS_IP>:3098/admin` (local access),
  or
- `https://example.com/admin` (once your domain points at the VPS, see Step 8).

Log in with your username + password.

> If the request host is not under `APP_DOMAIN` (and is not localhost), the app
> answers `403 Access denied` — this is a security measure, not a malfunction.

### Step 7 — Run it as a systemd service (so it starts automatically)

```bash
sudo cp deploy/xarchive.service /etc/systemd/system/xarchive.service
sudo nano /etc/systemd/system/xarchive.service
```

Adjust `APP_DOMAIN=example.com` to your domain, and make sure
`WorkingDirectory` / `BASE_DIR` / `CONFIG_PATH` / `CREDENTIALS_DIR` point to
your installation. `ADMIN_DOMAIN_ONLY=1` blocks localhost/IP access (optional).
Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now xarchive
sudo systemctl status xarchive      # should be "active (running)"
journalctl -u xarchive -f           # live logs
```

### Step 8 — HTTPS (recommended)

HTTPS is recommended for any host reachable from the internet. The example below
serves the whole app from one host (`example.com`) with a certificate from
[Certbot](https://certbot.eff.org/) / Let's Encrypt:

```nginx
server {
    listen 443 ssl;
    server_name example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3098;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_request_buffering off;
    }
}
```

### Step 9 — Optional: nginx upload proxy

> **You can skip this step.** It is only needed when the panel host sits behind
> a tunnel/proxy that limits request body size (for example a free Cloudflare
> Tunnel) and you want large uploads. Otherwise, leave **Backend URL** empty and
> the app serves uploads from the same host as the panel.

Put a second nginx server on a separate host for uploads and downloads:

```nginx
server {
    listen 8065 ssl;
    server_name api.example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    client_max_body_size 16G;

    location / {
        proxy_pass http://127.0.0.1:3098;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_request_buffering off;
    }
}
```

Then set **Backend URL** to `https://api.example.com:8065` in the Settings
panel. Leave it empty to serve uploads from the same host as the panel.

Final verification:

```bash
curl https://example.com/api/health
# {"status":"Google Drive Pooling API is running"}
```

Then open `https://example.com/admin`, log in, and add your first Drive account
via the **Connect Drive** button.

---

## Access modes

The admin panel can be opened from:

| Mode | URL | Notes |
|---|---|---|
| Local | `http://localhost:3098/admin`, `http://<VPS_IP>:3098/admin` | Works out of the box; no domain needed. |
| Domain | `https://example.com/admin`, `https://<any>.example.com/admin` | Any host under `APP_DOMAIN` is accepted. |
| Domain only | same as Domain | Enable **Restrict admin panel to domain** in Settings to block localhost/IP. |

The `APP_DOMAIN` environment variable decides which domain hosts are accepted.
Every host under it (apex and subdomains) is allowed; there is no fixed admin
subdomain.

---

## Settings panel

The **Settings** button in the top-right of the header (visible after login)
opens the settings form. Changes take effect **live, without a restart**, and
are saved automatically to `oauth_config.json` (with a `.bak` backup).

| Field | Description |
|---|---|
| Root folder ID | Drive folder the archive is rooted at |
| Primary download account | Main account for serving downloads (optional) |
| Account storage cap (GiB) | Per-account limit; `0` = unlimited |
| Admin username | Admin login username |
| New admin password | Leave empty to keep the current one (min. 8 characters) |
| Restrict admin panel to domain | Block localhost/IP access. Applies immediately. |
| Google OAuth Client ID / Secret | Leave the secret empty to keep the current one |
| Redirect URI | OAuth callback URL (must be HTTPS) |
| Backend URL | Optional nginx proxy for uploads/downloads. Leave empty to use this page's origin. |
| Auth URL | Leave empty to use this page's origin. |

Click **Launch setup wizard** (under the Google OAuth group) to create or
replace the OAuth client with guided steps and automatic validation.

After saving, the page reloads automatically **only if** the backend/auth URL
or the admin username changed.

## CLI commands

| Command | Purpose |
|---|---|
| `./xarchive` | Run the server (normal mode) |
| `./xarchive set-password 'password'` | Set the admin password (fresh install) |
| `./xarchive set-password` | Same, but the password is read from input (not shown in shell history) |
| `go build -o xarchive .` | Build the binary from source |
| `./scripts/build.sh` | Production build (static, small size) |

Known environment variables: `PORT`, `APP_DOMAIN`, `ADMIN_DOMAIN_ONLY`,
`BASE_DIR`, `CONFIG_PATH`, `CREDENTIALS_DIR`, `UPLOAD_TMP_DIR`,
`MAX_UPLOAD_BYTES`, `ACCOUNT_STORAGE_CAP_BYTES`, `BACKEND_URL`, `AUTH_URL`.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `403 Access denied` when opening `/admin` | The host is not under `APP_DOMAIN` (and is not localhost). Open it via a domain host or localhost. |
| `403` from localhost after enabling "Restrict admin panel to domain" | That is the setting working — open the panel from a domain host, or turn the setting off from the server shell. |
| Login always rejected | Make sure the password is set (`set-password`), the username matches, and the host is allowed. |
| Service fails to start | `journalctl -u xarchive -e` — usually a wrong `BASE_DIR` / `CONFIG_PATH`. |
| Connect Drive button fails / OAuth error | The `redirect_uri` in the config must match the one registered in Google Cloud **exactly** (including `https`). |
| Wizard: "Google rejected the client ID or client secret" | The pair is wrong, or the client is not a **Web application**. Recreate the OAuth client and re-enter both values. |
| Wizard: "redirect URI is not registered" | Add the exact redirect URI shown in the wizard to **Authorized redirect URIs** in Google Cloud, then validate again. |
| Upload fails with "storage full" | Check the **Storage pool** tab; raise the storage cap in Settings or add a Drive account. |
| Upload too large through a tunnel/proxy | Set **Backend URL** to an nginx host with a larger `client_max_body_size` (see Step 9). |
| Newly uploaded file does not appear | Wait ~30 seconds (cache) or delete another file in the same folder and reload. |

## Security

- **`oauth_config.json` and `credentials/` contain secrets** (client secret,
  OAuth tokens, password hash). Do not share them, do not commit them to git.
- Always use **HTTPS** — the admin password is sent from the browser.
- `secret_key` is generated automatically on first run. Changing it invalidates
  all active login sessions.
- `token_encryption_key` is generated automatically on first run and used to
  encrypt the secrets stored on disk — the OAuth tokens in
  `credentials/oauth_tokens.json` and the Google `client_secret` in
  `oauth_config.json` (AES-256-GCM, values written as
  `enc:v1:<base64(nonce+ciphertext)>`). **Keep a backup of it together with the
  token file** — if the key is lost, the stored secrets can no longer be
  decrypted and the accounts must be connected again. Legacy plaintext values
  are migrated to encrypted form on the first start after the upgrade.
- OAuth logins use **PKCE (S256)**: the code verifier is held in an HttpOnly
  cookie, so a leaked authorization code cannot be exchanged without it. The
  OAuth `state` is bound to the same cookie.
- Disconnecting a Drive account **revokes its Google grant** (best effort) before
  the local token is deleted, and a token Google already revoked is detected
  (`invalid_grant` / "token has been revoked") and dropped from the pool
  automatically.
- Change the admin password regularly via the **Settings** panel.
- The app listens on `127.0.0.1` only — do not expose the port to the internet
  without nginx/a tunnel in front of it.
- Enable **Restrict admin panel to domain** if you do not need localhost access.

## Architecture & development

- **Binary**: Go 1.22+, CGO disabled, 4 direct dependencies (`jwt/v5`,
  `x/crypto`, `x/oauth2`, `google-api-go-client`), everything else stdlib.
- **Layout**: `main.go` is a thin entry point calling `app.Run()`; all server
  code lives under `internal/app/` — `app` (router, server, CLI helper),
  `config` (env + `oauth_config.json`), `crypto` (JWT HS256 + bcrypt),
  `middleware` (CORS allowlist, security headers + CSP, host check, auth,
  per-IP rate limit), `drive` (account pool, quota, cache, parallel lookup,
  AES-256-GCM token encryption, revoked-token detection), `handlers` (HTTP
  endpoints). Tests live beside the code they cover.
- **File operations**: `PATCH /api/files/:id` renames and/or moves an item
  (body `{"name": "..."}`, `{"parent_id": "..."}` or both); the destination
  must be inside the archive and only the owning account may change an item.
  `DELETE /api/files/:id` permanently deletes.
- **Flow**: login (bcrypt + 120-minute JWT) → admin panel → upload via
  `POST /api/upload` (disk staging → resumable to Drive), download via
  `GET /api/download/:id` (streaming proxy, range supported).
- **Data layout**: `credentials/` (service accounts & OAuth tokens),
  `static/` (single frontend asset directory: `index.html`, `app.js`,
  `style.css`, `favicon.svg`), `oauth_config.json` (runtime configuration).

---

This repository **does not include a license file** — by default, all rights are
reserved. Contact the repo owner if you want to reuse this code.
