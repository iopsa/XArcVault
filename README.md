# Archive-GO

**Panel web untuk menjadikan banyak akun Google Drive sebagai satu kolam penyimpanan.**
*(A web panel that pools many Google Drive accounts into one storage pool.)*

Archive-GO adalah antarmuka administrasi untuk mengelola kumpulan akun Google
Drive: mengunggah file, menjelajahi isi folder, memantau kuota tiap akun,
menambah akun lewat login Google, dan menghapus file — semuanya dari satu
halaman web. Dirakit sebagai **satu binary Go** yang ringan (RAM ±10–20 MB),
pengganti aplikasi Node.js lama dengan fitur yang sama plus **panel Settings**
baru untuk mengubah konfigurasi tanpa restart.

---

## Daftar isi

- [Fitur](#fitur)
- [Yang Anda butuhkan](#yang-anda-butuhkan)
- [Cara instalasi langkah demi langkah](#cara-instalasi-langkah-demi-langkah)
- [Panel Settings](#panel-settings)
- [Perintah CLI](#perintah-cli)
- [Troubleshooting](#troubleshooting)
- [Keamanan](#keamanan)
- [Arsitektur & pengembangan](#arsitektur--pengembangan)

---

## Fitur

- **Upload banyak file / seisi folder sekaligus** — file masuk antrian, lalu
  otomatis dialihkan ke Drive dengan ruang kosong terbanyak.
- **Penjelajahan folder** — lihat isi folder, masuk/keluar folder, dan unduh
  file (mendukung *range request*, jadi video bisa di-seek).
- **Kuota tiap akun** — pantau pemakaian dan batas penyimpanan tiap akun.
- **Tambah akun Drive lewat Google (OAuth)** — akun yang ditambahkan bisa
  dilepas kapan saja; file di Drive akun tidak ikut terhapus.
- **Hapus file** dari pool.
- **Panel Settings** — ganti root folder, kuota per akun, username/password
  admin, kredensial Google OAuth, dan URL backend lewat form, **langsung aktif
  tanpa restart**, tersimpan otomatis ke file konfigurasi.
- **Login aman** — token JWT (berakhir 120 menit) + pembatasan percobaan login.

---

## Yang Anda butuhkan

1. **VPS / server Linux** — Ubuntu 22.04+ atau Debian 12+, RAM minimal 512 MB.
2. **Domain** — dengan dua *sub-domain* yang diarahkan (DNS A record) ke IP
   publik VPS Anda:
   - `upload1.domainanda.com` — untuk panel admin
   - `api.domainanda.com` — untuk upload/unduh file (oleh nginx)
3. **Project Google Cloud + OAuth Client** — gratis, dibuat ±5 menit (Lihat
   [Langkah 2](#langkah-2--buat-oauth-client-di-google-cloud)).
4. **Satu folder Google Drive** — sebagai "root" tempat semua file archive
   disimpan (folder pribadi atau *Shared Drive*).
5. **Go 1.22+** — *atau* cukup unduh binary dari halaman
   [Releases](https://github.com/x-inu/Archive-GO/releases) (tidak perlu
   install Go sama sekali).

---

## Cara instalasi langkah demi langkah

### Langkah 1 — Siapkan folder root di Google Drive

1. Buka [drive.google.com](https://drive.google.com), buat folder baru
   (misalnya `Archive`), atau gunakan *Shared Drive* yang sudah ada.
2. Buka folder itu, lalu salin **ID folder** dari URL:
   `https://drive.google.com/drive/folders/`**`1AbCdEfGhIjKlMnOpQrStUvWxYz`**
   → ID-nya adalah `1AbCdEfGhIjKlMnOpQrStUvWxYz`.

### Langkah 2 — Buat OAuth Client di Google Cloud

> OAuth Client dipakai agar tombol **Connect Drive** bisa meminta izin ke
> akun Google Anda. Anda hanya perlu melakukan ini **sekali**.

1. Buka [console.cloud.google.com](https://console.cloud.google.com) dan buat
   project baru (misalnya `archive`), atau pakai project yang sudah ada.
2. Menu **APIs & Services → Library** → cari **Google Drive API** →
   **Enable**.
3. Menu **APIs & Services → OAuth consent screen** → pilih **External** →
   isi nama aplikasi (misalnya `Archive-GO`) dan email Anda → **Save**.
   - Agar tidak perlu verifikasi Google, biarkan consent screen di mode
     **Testing** dan tambahkan email-EMAIL akun yang akan dipakai sebagai
     **test users** (maks. 100 user).
4. Menu **APIs & Services → Credentials** → **Create Credentials → OAuth
   client ID** → tipe **Web application**.
   - **Authorized redirect URI**: isi dengan
     `https://upload1.domainanda.com/api/auth/google/callback`
     (sesuaikan domain Anda — harus **persis** sama, termasuk huruf besar/kecil).
   - Klik **Create** — akan muncul **Client ID** dan **Client Secret**.
     Salin keduanya.

### Langkah 3 — Pasang Archive-GO di VPS

```bash
# Opsi A: dari source (butuh Go 1.22+)
sudo apt update && sudo apt install -y git golang-go   # contoh untuk Debian/Ubuntu
cd /opt
sudo git clone https://github.com/x-inu/Archive-GO.git archive-go
cd archive-go
go build -o archive-go .

# Opsi B: pakai binary rilis (tanpa install Go)
cd /opt
sudo mkdir -p archive-go && cd archive-go
# unduh Archive-GO_1.0.0_linux_amd64.tar.gz dari halaman Releases, lalu:
sudo tar -xzf ~/Archive-GO_1.0.0_linux_amd64.tar.gz
sudo chmod +x archive-go
```

### Langkah 4 — Buat file konfigurasi

```bash
cp oauth_config.example.json oauth_config.json
nano oauth_config.json
```

Isi sesuai data Anda:

| Field | Isi dengan |
|---|---|
| `root_folder_id` | ID folder dari Langkah 1 |
| `client_id` | Client ID dari Langkah 2 |
| `client_secret` | Client Secret dari Langkah 2 |
| `redirect_uri` | URL redirect yang Anda daftarkan di Langkah 2 |
| `admin_username` | Username login admin (default `admin`) |
| `secret_key` | **Biarkan kosong** — otomatis dibuat saat pertama dijalankan |

Field `admin_password_hash` **jangan diisi manual** — gunakan perintah di
Langkah 5.

### Langkah 5 — Set password admin

```bash
./archive-go set-password 'passwordAndaYangKuat'
```

Perintah ini membuat *hash* password secara otomatis dan menyimpannya ke
`oauth_config.json` (aman, atomik). Minimal 8 karakter.

### Langkah 6 — Coba jalankan

```bash
APP_DOMAIN=domainanda.com ./archive-go
```

Sampai muncul baris `GDrive Pooling Admin Backend (Go) running on
127.0.0.1:3098`. Sekarang coba buka `http://IP_VPS:3098/admin` di browser
(sementara pakai IP, sebelum nginx dipasang) dan login dengan username +
password Anda.

> Akses panel **harus** lewat host `upload1.domainanda.com` (atau
> `api.domainanda.com`). Kalau dibuka lewat IP/browser lain, aplikasi
> menjawab `403 Access denied` — ini pengaman, bukan kerusakan.

### Langkah 7 — Jadikan service systemd (supaya otomatis nyala)

```bash
sudo cp deploy/archive-go.service /etc/systemd/system/archive-go.service
sudo nano /etc/systemd/system/archive-go.service
```

Sesuaikan `APP_DOMAIN=example.com` dengan domain Anda, dan pastikan
`WorkingDirectory`/`BASE_DIR`/`CONFIG_PATH`/`CREDENTIALS_DIR` menunjuk ke
lokasi instalasi Anda. Lalu:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now archive-go
sudo systemctl status archive-go      # harus "active (running)"
journalctl -u archive-go -f           # log berjalan
```

### Langkah 8 — Pasang domain + HTTPS (nginx)

Contoh konfigurasi nginx (certificate dari [Certbot](https://certbot.eff.org/)
/ Let's Encrypt):

```nginx
# Panel admin
server {
    listen 443 ssl;
    server_name upload1.domainanda.com;
    ssl_certificate     /etc/letsencrypt/live/domainanda.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/domainanda.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3098;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

# Backend upload/unduh (dibatasi ukuran body 16 GB)
server {
    listen 8065 ssl;
    server_name api.domainanda.com;
    ssl_certificate     /etc/letsencrypt/live/domainanda.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/domainanda.com/privkey.pem;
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

> **Catatan Cloudflare Tunnel:** kalau Anda memakai Cloudflare Tunnel (bukan
> nginx langsung), `backend_url` di panel Settings otomatis diarahkan ke
> `https://api.domainanda.com:8065` — upload/unduh tetap lewat nginx karena
> Tunnel membatasi ukuran *body* request.

Verifikasi akhir:

```bash
curl https://upload1.domainanda.com/api/health
# {"status":"Google Drive Pooling API is running"}
```

Lalu buka `https://upload1.domainanda.com/admin`, login, dan tambahkan akun
Drive pertama Anda lewat tombol **Connect Drive**.

---

## Panel Settings

Tombol **Settings** di kanan atas header (muncul setelah login) membuka form
pengaturan. Perubahan **langsung berlaku tanpa restart** dan otomatis
disimpan ke `oauth_config.json` (dengan backup `.bak`).

| Field | Keterangan |
|---|---|
| Root folder ID | Folder Drive tempat archive berakar |
| Primary download account | Akun utama untuk melayani unduhan (opsional) |
| Account storage cap (GiB) | Batas per akun; `0` = tanpa batas |
| Admin username | Username login admin |
| New admin password | Kosongkan bila tidak ingin mengganti (min. 8 karakter) |
| Google OAuth Client ID / Secret | Kosongkan secret bila tidak ingin mengganti |
| Redirect URI | URL callback OAuth (harus HTTPS) |
| Backend URL / Auth URL | Kosongkan untuk nilai bawaan |

Setelah menyimpan, halaman akan otomatis memuat ulang **hanya jika** URL
backend/auth atau username admin berubah.

## Perintah CLI

| Perintah | Kegunaan |
|---|---|
| `./archive-go` | Menjalankan server (mode normal) |
| `./archive-go set-password 'password'` | Men-set password admin (install baru) |
| `./archive-go set-password` | Sama, tapi password dibaca dari input (tidak tampil di riwayat shell) |
| `go build -o archive-go .` | Membangun binary dari source |
| `./scripts/build.sh` | Build produksi (static, ukuran kecil) |

Variabel lingkungan yang dikenal: `PORT`, `APP_DOMAIN`, `BASE_DIR`,
`CONFIG_PATH`, `CREDENTIALS_DIR`, `UPLOAD_TMP_DIR`, `MAX_UPLOAD_BYTES`,
`ACCOUNT_STORAGE_CAP_BYTES`, `BACKEND_URL`, `AUTH_URL`.

## Troubleshooting

| Gejala | Penyebab / solusi |
|---|---|
| `403 Access denied` saat membuka `/admin` | Panel hanya boleh dibuka lewat host `upload1.domainanda.com` / `api.domainanda.com`. Buka lewat URL itu. |
| Login selalu ditolak | Pastikan password sudah di-set (`set-password`), username cocok, dan Anda login lewat host admin. |
| Service gagal start | `journalctl -u archive-go -e` — biasanya path `BASE_DIR`/`CONFIG_PATH` salah. |
| Tombol Connect Drive gagal / OAuth error | `redirect_uri` di config harus **persis** sama dengan yang terdaftar di Google Cloud (termasuk `https`). |
| Upload gagal "penyimpanan penuh" | Cek tab **Storage pool**; naikkan *storage cap* di Settings atau tambah akun Drive. |
| File yang baru diupload tidak muncul | Tunggu ±30 detik (cache) atau hapus file lain di folder yang sama lalu muat ulang. |

## Keamanan

- **`oauth_config.json` dan `credentials/` berisi rahasia** (client secret,
  token OAuth, hash password). Jangan bagikan, jangan unggah ke git.
- Selalu gunakan **HTTPS** — password admin dikirim dari browser.
- `secret_key` dibuat otomatis saat pertama jalan. Menggantinya membatalkan
  semua sesi login yang sedang aktif.
- Ganti password admin secara berkala lewat panel **Settings**.
- Aplikasi hanya mendengarkan di `127.0.0.1` — jangan buka portnya ke
  internet tanpa nginx/tunnel di depannya.

## Arsitektur & pengembangan

- **Binary**: Go 1.22+, CGO mati, dependensi 4 paket (`jwt/v5`, `x/crypto`,
  `x/oauth2`, `google-api-go-client`), sisanya stdlib.
- **Paket**: `config` (env + `oauth_config.json`), `crypto` (JWT HS256 +
  bcrypt), `middleware` (CORS, security headers, host check, auth, rate
  limit), `drive` (pool akun, quota, cache, lookup paralel), `handlers`
  (HTTP endpoints).
- **Alur**: login (bcrypt + JWT 120 menit) → panel admin → upload lewat
  `POST /api/upload` (staging di disk → resumable ke Drive), unduh lewat
  `GET /api/download/:id` (proxy streaming, mendukung range).
- **Struktur data**: `credentials/` (service account & token OAuth),
  `static/` + `static_admin/` (aset frontend), `oauth_config.json` (konfigurasi
  runtime).

---

Repo ini **belum memiliki berkas lisensi** — secara default semua hak milik
pencipta. Hubungi pemilik repo bila ingin menggunakan ulang kode ini.
