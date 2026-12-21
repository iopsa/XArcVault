<p align="center">
  <img src="static/favicon.svg" width="120" alt="XArcVault logo">
</p>

<h1 align="center">XArcVault</h1>

<p align="center"><strong>Many Google Drive accounts, one storage pool, one simple web panel.</strong></p>

Connect several Google Drive accounts and XArcVault treats them as a
single big storage. Upload a file and it automatically goes to the
account with the most free space. Browse, preview, download, rename,
move, and delete everything from one page.

It is a single small program (Go binary, ~10–20 MB RAM). No database.
Only you can open it — every page needs your admin password.

![Dashboard](docs/screenshot.jpg)

*The XArcVault dashboard — pool overview and connected Drive accounts at a glance.*

## Screenshots

| **Login** | **File manager** |
| :---: | :---: |
| ![Login](docs/screenshot-login.jpg) | ![File manager](docs/screenshot-files.jpg) |
| **Dashboard** | **Storage pool** |
| ![Dashboard](docs/screenshot.jpg) | ![Storage pool](docs/screenshot-storage.jpg) |

## Features

- **Automatic upload routing** — uploads go to the account with the
  most free space. Multi-file and whole-folder uploads supported.
- **File manager** — preview image/video/audio/PDF/text, download,
  rename, move, create folders, delete permanently (quota freed
  immediately).
- **Quota view** — used/free space for every account and the pool total.
  If an account's Google access expires, a banner asks you to reconnect.
- **Password + optional 2FA** — login is password-only; you can add a
  TOTP authenticator code in Settings.
- **Backup** — export your config + connected accounts from Settings,
  import them on a new install. Optional passphrase encryption.
- **Light/dark theme** — remembered; first visit follows your system.

## Requirements

- A Linux VPS (Debian 12+ / Ubuntu 22.04+, 512 MB RAM is enough), or
  macOS (Apple silicon). No Windows builds — use Linux, Docker, or WSL2.
- Go 1.26.12+ only if you build from source.
- One or more Google accounts.

## Quick start

### Option A: download a release (easiest)

Download the tarball for your system from the
[Releases page](https://github.com/iopsa/XArcVault/releases), then:

```bash
mkdir xarcvault
tar -xzf XArcVault-<version>-linux-x64.tar.gz -C xarcvault
cd xarcvault
./xarcvault
```

### Option B: build from source

```bash
git clone https://github.com/iopsa/XArcVault.git
cd XArcVault
go build -o xarcvault .
./xarcvault
```

### First login

Open `http://localhost:3098` and log in with the default password
`ChangeMe`. The panel makes you set your own password right away.

Then connect your Drive accounts: **Settings → Connect Drive** and
follow the wizard. It guides you through creating the Google OAuth
client and checks everything before saving.

> Note: each connected account grants access to its whole Drive.
> Only connect accounts you own.

## Run it on a server (systemd)

```bash
sudo useradd --system --home /opt/xarcvault --shell /usr/sbin/nologin xarcvault
sudo install -d -o root -g root -m 0755 /opt/xarcvault
sudo install -o root -g root -m 0755 xarcvault /opt/xarcvault/xarcvault
sudo cp -r static /opt/xarcvault/static
sudo install -d -o xarcvault -g xarcvault -m 0700 /var/lib/xarcvault
# Edit APP_DOMAIN in deploy/xarcvault.service first (your real domain),
# then install and start:
sudo install -o root -g root -m 0644 deploy/xarcvault.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now xarcvault
```

Your data (config + connected accounts) lives in `/var/lib/xarcvault`.
To upgrade: replace the binary and `static/` together, then
`sudo systemctl restart xarcvault`. Your data is not touched.

## Run with Docker

Docker needs the source code (the Dockerfile is not in the release
tarball), so clone the repo first (Option B above), then:

```bash
docker build -t xarcvault .
docker run -d --name xarcvault -p 127.0.0.1:3098:3098 \
  -e APP_DOMAIN=panel.your-domain.com -v xarcvault-data:/data xarcvault
```

## Domain / remote access

By default the panel only listens on `127.0.0.1:3098` (this computer
only). For remote access, put it behind your HTTPS reverse proxy
(nginx, Caddy, Cloudflare Tunnel, …) and set `APP_DOMAIN` to your
domain, e.g. `APP_DOMAIN=panel.your-domain.com ./xarcvault`.
Only your domain (and localhost) may open the panel; other hosts
get `403`.

## Settings

Almost everything can be changed in the panel's **Settings** page —
root folder, storage cap per account, password, 2FA, OAuth client,
backup export/import. No restart needed.

Useful environment variables (all optional):

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `3098` | Listen port |
| `BIND_ADDR` | `127.0.0.1` | Listen address |
| `APP_DOMAIN` | — | Your domain; unset = localhost only |
| `CONFIG_PATH` | `oauth_config.json` | Config file location |
| `CREDENTIALS_DIR` | `credentials/` | Connected-account data |
| `MAX_UPLOAD_BYTES` | 16 GiB | Per-file upload limit |
| `ACCOUNT_STORAGE_CAP_BYTES` | 13 GiB | Per-account cap for upload routing (`0` = unlimited) |
| `TRUST_CF_CONNECTING_IP` | off | Set `1` **only** when Cloudflare itself terminates the connection and overwrites the header |

Commands: `./xarcvault` (run), `./xarcvault set-password`,
`./xarcvault --version`, `./xarcvault --help`.

## Security basics

- Always use **HTTPS** if the panel is reachable from the internet.
- Never share or commit `oauth_config.json`, `credentials/`, or a
  backup file — they contain the keys to your accounts. Prefer a
  passphrase-encrypted backup.
- Deleting in the panel is **permanent** (no trash, no undo) and
  frees quota immediately. The confirm dialog warns you first.
- Lost your 2FA authenticator? Stop the server, remove the
  `totp_secret` line from `oauth_config.json`, start it again.

## Troubleshooting

| Problem | Fix |
|---|---|
| `403 Access denied` | Open it via localhost or your `APP_DOMAIN` |
| Login rejected | Fresh installs start with `ChangeMe` |
| OAuth redirect error | The redirect URI in Google Cloud must match exactly |
| Upload says storage full | Raise the per-account cap in Settings, or connect another account |
| "Reconnect required" banner | Click Reconnect and sign in with that account again |
| New file does not appear | Wait ~30 seconds and reload |

## License

[MIT](LICENSE)
