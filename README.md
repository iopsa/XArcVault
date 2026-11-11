# Archive-GO

**A web panel that pools many Google Drive accounts into one storage pool.**

Archive-GO is an administration interface for managing a pool of Google Drive
accounts: upload files, browse folder contents, monitor per-account quota, add
accounts via Google login, and delete files — all from a single web page. It is
built as a **single lightweight Go binary** (RAM ~10–20 MB), a replacement for
the old Node.js app with the same feature set plus a new **Settings panel** for
changing configuration without a restart.

---

## Table of contents

- [Features](#features)
- [What you need](#what-you-need)
- [Step-by-step installation](#step-by-step-installation)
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
- **Settings panel** — change the root folder, per-account quota, admin
  username/password, Google OAuth credentials, and backend URLs from a form,
  **live without a restart**, saved automatically to the config file.
- **Secure login** — JWT token (120-minute expiry) + login attempt throttling.

---

## What you need

1. **A Linux VPS** — Ubuntu 22.04+ or Debian 12+, at least 512 MB RAM.
2. **A domain** — with DNS A records pointing to your VPS's public IP. You can
   use the apex domain and any subdomains you like; the examples below use:
   - `upload1.example.com` — admin panel
   - `api.example.com` — file upload/download (through nginx)

   > These hostnames are **optional examples, not requirements**. The app
   > accepts the apex domain and every subdomain of the domain you configure in
   > `APP_DOMAIN`; `upload1.` and `api.` are simply the built-in defaults used
   > for the admin panel and the upload backend.
3. **A Google Cloud project + OAuth client** — free, takes about 5 minutes (see
   [Step 2](#step-2--create-an-oauth-client-in-google-cloud)).
4. **One Google Drive folder** — the "root" where all archived files are stored
   (a personal folder or a Shared Drive).
5. **Go 1.22+** — *or* just download the binary from the
   [Releases](https://github.com/x-inu/Archive-GO/releases) page (no Go
   installation needed).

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

1. Open [console.cloud.google.com](https://console.cloud.google.com) and create
   a new project (e.g. `archive`), or use an existing one.
2. Go to **APIs & Services → Library** → search for **Google Drive API** →
   **Enable**.
3. Go to **APIs & Services → OAuth consent screen** → choose **External** →
   fill in the app name (e.g. `Archive-GO`) and your email → **Save**.
   - To avoid Google's verification process, keep the consent screen in
     **Testing** mode and add the emails of the accounts you will use as
     **test users** (max 100 users).
4. Go to **APIs & Services → Credentials** → **Create Credentials → OAuth
   client ID** → type **Web application**.
   - **Authorized redirect URI**: enter
     `https://upload1.example.com/api/auth/google/callback`
     (adjust to your domain — it must match **exactly**, including
     upper/lowercase).
   - Click **Create** — the **Client ID** and **Client Secret** appear. Copy
     both.

### Step 3 — Install Archive-GO on the VPS

```bash
# Option A: from source (needs Go 1.22+)
sudo apt update && sudo apt install -y git golang-go   # example for Debian/Ubuntu
cd /opt
sudo git clone https://github.com/x-inu/Archive-GO.git archive-go
cd archive-go
go build -o archive-go .

# Option B: use the release binary (no Go install)
cd /opt
sudo mkdir -p archive-go && cd archive-go
# download Archive-GO_1.0.0_linux_amd64.tar.gz from the Releases page, then:
sudo tar -xzf ~/Archive-GO_1.0.0_linux_amd64.tar.gz
sudo chmod +x archive-go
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
| `secret_key` | **Leave empty** — generated automatically on first run |

Do **not** fill in `admin_password_hash` manually — use the command in Step 5.

### Step 5 — Set the admin password

```bash
./archive-go set-password 'yourStrongPassword'
```

This command creates the password hash automatically and saves it to
`oauth_config.json` (safe, atomic). Minimum 8 characters.

### Step 6 — Try running it

```bash
APP_DOMAIN=example.com ./archive-go
```

Wait for the line `GDrive Pooling Admin Backend (Go) running on
127.0.0.1:3098`. Then open `http://VPS_IP:3098/admin` in a browser
(temporarily via IP, before nginx is set up) and log in with your username +
password.

> Panel access **must** go through a host under your `APP_DOMAIN` (for example
> `upload1.example.com` or `api.example.com`, or the apex domain itself). If
> opened via IP or another domain, the app answers `403 Access denied` — this
> is a security measure, not a malfunction.

### Step 7 — Run it as a systemd service (so it starts automatically)

```bash
sudo cp deploy/archive-go.service /etc/systemd/system/archive-go.service
sudo nano /etc/systemd/system/archive-go.service
```

Adjust `APP_DOMAIN=example.com` to your domain, and make sure
`WorkingDirectory` / `BASE_DIR` / `CONFIG_PATH` / `CREDENTIALS_DIR` point to
your installation. Then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now archive-go
sudo systemctl status archive-go      # should be "active (running)"
journalctl -u archive-go -f           # live logs
```

### Step 8 — Set up domains + HTTPS (nginx)

Example nginx configuration (certificate from [Certbot](https://certbot.eff.org/)
/ Let's Encrypt):

```nginx
# Admin panel
server {
    listen 443 ssl;
    server_name upload1.example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3098;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

# Upload/download backend (body size capped at 16 GB)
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

> **Cloudflare Tunnel note:** if you use a Cloudflare Tunnel instead of direct
> nginx, the `backend_url` in the Settings panel is pointed at
> `https://api.example.com:8065` — uploads/downloads still go through nginx
> because the Tunnel caps request body size.

Final verification:

```bash
curl https://upload1.example.com/api/health
# {"status":"Google Drive Pooling API is running"}
```

Then open `https://upload1.example.com/admin`, log in, and add your first Drive
account via the **Connect Drive** button.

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
| Google OAuth Client ID / Secret | Leave the secret empty to keep the current one |
| Redirect URI | OAuth callback URL (must be HTTPS) |
| Backend URL / Auth URL | Leave empty for the default values |

After saving, the page reloads automatically **only if** the backend/auth URL
or the admin username changed.

## CLI commands

| Command | Purpose |
|---|---|
| `./archive-go` | Run the server (normal mode) |
| `./archive-go set-password 'password'` | Set the admin password (fresh install) |
| `./archive-go set-password` | Same, but the password is read from input (not shown in shell history) |
| `go build -o archive-go .` | Build the binary from source |
| `./scripts/build.sh` | Production build (static, small size) |

Known environment variables: `PORT`, `APP_DOMAIN`, `BASE_DIR`, `CONFIG_PATH`,
`CREDENTIALS_DIR`, `UPLOAD_TMP_DIR`, `MAX_UPLOAD_BYTES`,
`ACCOUNT_STORAGE_CAP_BYTES`, `BACKEND_URL`, `AUTH_URL`.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `403 Access denied` when opening `/admin` | The panel may only be opened via a host under your `APP_DOMAIN`. Open it via that URL. |
| Login always rejected | Make sure the password is set (`set-password`), the username matches, and you log in via the admin host. |
| Service fails to start | `journalctl -u archive-go -e` — usually a wrong `BASE_DIR` / `CONFIG_PATH`. |
| Connect Drive button fails / OAuth error | The `redirect_uri` in the config must match the one registered in Google Cloud **exactly** (including `https`). |
| Upload fails with "storage full" | Check the **Storage pool** tab; raise the storage cap in Settings or add a Drive account. |
| Newly uploaded file does not appear | Wait ~30 seconds (cache) or delete another file in the same folder and reload. |

## Security

- **`oauth_config.json` and `credentials/` contain secrets** (client secret,
  OAuth tokens, password hash). Do not share them, do not commit them to git.
- Always use **HTTPS** — the admin password is sent from the browser.
- `secret_key` is generated automatically on first run. Changing it invalidates
  all active login sessions.
- Change the admin password regularly via the **Settings** panel.
- The app listens on `127.0.0.1` only — do not expose the port to the internet
  without nginx/a tunnel in front of it.

## Architecture & development

- **Binary**: Go 1.22+, CGO disabled, 4 direct dependencies (`jwt/v5`,
  `x/crypto`, `x/oauth2`, `google-api-go-client`), everything else stdlib.
- **Packages**: `config` (env + `oauth_config.json`), `crypto` (JWT HS256 +
  bcrypt), `middleware` (CORS allowlist, security headers + CSP, host check,
  auth, per-IP rate limit), `drive` (account pool, quota, cache, parallel
  lookup), `handlers` (HTTP endpoints).
- **Flow**: login (bcrypt + 120-minute JWT) → admin panel → upload via
  `POST /api/upload` (disk staging → resumable to Drive), download via
  `GET /api/download/:id` (streaming proxy, range supported).
- **Data layout**: `credentials/` (service accounts & OAuth tokens),
  `static/` + `static_admin/` (frontend assets), `oauth_config.json` (runtime
  configuration).

---

This repository **does not include a license file** — by default, all rights are
reserved. Contact the repo owner if you want to reuse this code.
