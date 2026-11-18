# Zero-Config Google Drive OAuth — Riset & Desain Arsitektur

**Status:** Opsi **B (wizard setup terpandu)** di §10 diimplementasikan pada
12 Nov 2026 di branch `feat/oauth-setup-wizard`: wizard 4 langkah di panel admin,
validasi kredensial otomatis (format + probe Google), dan enkripsi
`client_secret` saat disimpan. Zero-config penuh (opsi A / relay) **tidak**
diterapkan.
**Tanggal:** 11 Nov 2026
**Repo:** `/home/xarchive` @ `main` (`5862d56`, release `v1.1.0`)
**Sumber:** dokumen resmi Google (tautan di setiap bagian).

---

## 1. Ringkasan eksekutif

**Tujuan:** user akhir tidak pernah membuka `console.cloud.google.com`; kredensial
OAuth dimiliki developer (bukan user).

**Kesimpulan:**

1. Secara teknis, zero-config penuh **mungkin** hanya lewat satu pola:
   **shared OAuth client + central callback relay** (opsi B). Tidak ada jalan
   resmi lain yang mendukung scope `drive` penuh.
2. Pola itu **berat dan berisiko kebijakan**, bukan sekadar menambal kode:
   - Client secret Web application harus ada di binary publik (melanggar
     "keep these credentials confidential") **atau** relay harus melihat token
     (beban privasi & kepercayaan).
   - Scope `drive` bersifat *restricted* → butuh verifikasi Google + security
     assessment CASA **tahunan** + privacy policy.
   - Semua instalasi berbagi kuota project developer; satu abuse mengenai semua;
     pencabutan client = semua instalasi mati sekaligus.
   - Relay adalah target serangan tinggi (melihat authorization code).
3. **Rekomendasi:** jangan bangun opsi B. Pakai **wizard setup terpandu**
   (pendekatan "hampir zero-config") atau pertahankan model manual. Ini resmi,
   aman, stabil, dan mudah — sesuai prioritas Anda ("official, safe, stable,
   easy-to-use over risky zero-config").

---

## 2. Temuan riset (sumber resmi)

### 2.1 Redirect URI tidak mendukung wildcard

- [Web-server OAuth](https://developers.google.com/identity/protocols/oauth2/web-server):
  > "The value must exactly match one of the authorized redirect URIs for the
  > OAuth 2.0 client, which you configured in the API Console. If this value
  > doesn't match an authorized URI, you will get a 'redirect_uri_mismatch'
  > error."
- Aturan validasi redirect URI:
  > "Redirect URIs cannot contain ... Wildcard characters (`*`) ..."
  > "Redirect URIs cannot contain the fragment component."
  > "Redirect URIs cannot contain open redirects."

**Konsekuensi:** satu OAuth client hanya bisa dipakai di daftar domain yang
terbatas dan terdaftar satu per satu. Tidak ada "domain apa saja".

### 2.2 Device/limited-input flow tidak mendukung `drive`

- [Limited-input device flow](https://developers.google.com/identity/protocols/oauth2/limited-input-device):
  > "The OAuth 2.0 flow for devices is supported only for the following scopes:
  > OpenID Connect (`email`, `openid`, `profile`), Drive API
  > `https://www.googleapis.com/auth/drive.appdata`,
  > `https://www.googleapis.com/auth/drive.file`, YouTube API ..."

`https://www.googleapis.com/auth/drive` **tidak ada** di daftar.

**Konsekuensi:** device flow tidak bisa dipakai untuk pooling, karena pooling
butuh `drive` penuh agar semua akun melihat folder root yang sama. `drive.file`
bersifat per-user/per-file dan akan memutus pooling.

### 2.3 Loopback (native client) hanya untuk mesin yang sama

- Native/installed app boleh memakai `http://127.0.0.1:{port}` (RFC 8252) dan
  **tidak butuh client secret** — cocok dengan PKCE.
- Tapi browser harus ada di mesin yang sama dengan server. Untuk VPS + domain,
  browser user bersifat remote → tidak bisa.

### 2.4 Scope `drive` = *restricted*

- [Restricted scope verification](https://developers.google.com/identity/protocols/oauth2/production-readiness/restricted-scope-verification):
  > "Apps accessing restricted data from or through a third-party server must
  > undergo an annual security assessment by a Google-approved third party."
  > "apps must be reverified for compliance and complete a security assessment
  > at least every 12 months after your assessor's Letter of Assessment (LOA)
  > approval date."
- Framework: **CASA** (App Defense Alliance / cloud application security
  assessment).
- Exception: personal use, development/testing/staging, service-owned data,
  internal use within an organization, domain-wide installation.
- [User Data Policy](https://developers.google.com/terms/api-services-user-data-policy):
  > "If you have obtained authorized client credentials to access Google API
  > Services, keep these credentials confidential."

### 2.5 Kuota Drive API (mulai 1 Mei 2026)

- [Drive API limits](https://developers.google.com/drive/api/guides/limits):

| Jenis batas | Nilai |
|---|---|
| Per menit per project | 1.000.000 quota units |
| Per menit per user per project | 325.000 quota units |
| Per hari per project (egress) | 1 TB |
| Ambang billing per hari per project | 400.000.000 quota units |

- Biaya unit per method: `list` = 100, `files.get` (tanpa media) = 5,
  download = 200, `edit` = 50.
- Project yang memakai API antara Nov 2025–Apr 2026 memakai kuota lama; project
  baru setelah 1 Mei 2026 memakai kuota di atas.
- **"You cannot request an increase on this daily threshold limit."**

### 2.6 Kebijakan kredensial

- User Data Policy: kredensial client harus **dirahasiakan**.
- Web application client = secret harus rahasia. Native/installed app = secret
  tidak diperlukan dan tidak rahasia.
- Membakar secret Web client ke binary yang didistribusikan = risiko kebijakan
  nyata (bukan sekadar risiko teknis).

---

## 3. Akar masalah

Alur OAuth server-side: browser → Google → `redirect_uri` → aplikasi menukar
`code`. Redirect URI **harus** terdaftar persis di console. Dengan client bersama
yang dibagikan ke banyak instalasi dengan domain/IP/port berbeda-beda, **tidak
ada redirect URI yang cocok** — kecuali dipilih salah satu dari dua jalan yang
keduanya mahal:

- mendaftarkan banyak redirect URI (tidak skalabel, tetap butuh user buka console),
- atau memakai **central callback** yang menampung code lalu meneruskannya.

---

## 4. Perbandingan opsi

| Opsi | Cara | Zero-config? | Butuh console? | Harga / risiko |
|---|---|---|---|---|
| **A. Shared client + direct callback** | User isi redirect URI sendiri di console | ❌ | Ya | Tetap buka console → gagal tujuan |
| **B. Shared client + central callback** | Server developer menampung callback, lalu forward `code` ke instalasi user | ✅ (teoritis) | Tidak | Lihat §5–§9 |
| **C. Native client + loopback** | Redirect ke `http://127.0.0.1:{port}` | ✅ | Tidak | Hanya localhost; browser harus di mesin yang sama |
| **D. Device flow** | User buka URL di perangkat lain, masukkan user code | ✅ | Tidak | Scope `drive` **tidak tersedia** → tidak bisa pooling |
| **E. Wizard setup terpandu** | Panel memandu user membuat client sendiri (klik per klik + validasi) | ⚠️ Hampir | Ya (sekali) | Aman, patuh, quota per user, domain apa saja |
| **F. Model sekarang (manual)** | User buat client sendiri di console | ❌ | Ya (sekali) | Aman, patuh, tanpa beban compliance |

**Kesimpulan:** opsi B adalah satu-satunya yang benar-benar zero-config untuk
instalasi domain/remote. Opsi C dan D tidak memenuhi kasus pooling. Opsi E/F
yang resmi dan aman.

---

## 5. Desain opsi B — central callback (jika tetap dilanjutkan)

> Bagian ini menjawab "bagaimana jika zero-config penuh tetap diinginkan".
> Bukan rekomendasi.

### 5.1 Alur

```
Browser user        XArchive user             Relay developer          Google
     |                       |                        |                    |
  1. Klik "Connect Drive"    |                        |                    |
     |---------------------->|                        |                    |
     |                       | 2. state = HMAC(inst_secret,                       |
     |                       |      {inst_id, return_url, nonce, exp})           |
     |                       |    code_verifier -> cookie HttpOnly              |
     |                       | 3. 302 -> Google: client_id=bawaan,               |
     |                       |      redirect_uri=RELAY, state, code_challenge    |
     |<----------------------|                        |                    |
     | 4. Consent Google      |                        |                    |
     |---------------------------------------------->|                    |
     |                       |                        | 5. 302 RELAY/callback?code&state
     |                       |                        | 6. validasi HMAC + exp, forward SEKALI
     |                       |                        | 7. 302 -> return_url?code&state
     |                       |<-----------------------|                    |
     |                       | 8. verifikasi state cookie + HMAC, ambil verifier |
     |                       | 9. token exchange (server-side, client_secret)  |
     |                       | 10. simpan token terenkripsi, reload pool        |
```

### 5.2 Komponen

| Komponen | Lokasi | Tugas |
|---|---|---|
| Built-in client ID/secret | binary | Identitas OAuth ke Google |
| Relay server | infrastructure developer | Menerima callback Google, memvalidasi state, meneruskan `code` |
| Instance registration | relay DB | `instance_id` ↔ `return_url` ↔ `inst_secret` |
| State bertanda tangan | XArchive | Mengikat instalasi + return URL + expiry |
| PKCE verifier | cookie HttpOnly | Membuktikan client yang sama menukar code |

### 5.3 Keamanan

- **State bertanda tangan (HMAC)** dengan `inst_secret` per instalasi, berisi
  `instance_id`, `return_url`, `nonce`, `exp`. Ditandatangani oleh instance,
  diverifikasi oleh relay dan oleh instance saat callback.
- **PKCE S256** seperti sekarang: `code_verifier` di cookie HttpOnly
  (`oauth_verifier`). Code yang dibajak tidak bisa ditukar tanpa verifier.
- **Replay protection:** `nonce` + `exp` (mis. 10 menit); relay mem-forward
  **sekali**; instance menolak state yang sudah dipakai / kedaluwarsa.
- **Isolasi instalasi:** token tetap disimpan lokal di `credentials/` per
  instalasi, terenkripsi AES-256-GCM. Relay **tidak** menyimpan token.
- **Relay hardening:** HTTPS wajib, tidak log `code`/`token`, rate limit,
  validasi `return_url` (HTTPS + path callback), forward-only.
- **Tidak ada rahasia di frontend:** client secret, access token, refresh token
  tidak pernah dikirim ke browser.

### 5.4 Integrasi ke kode existing

| File | Perubahan |
|---|---|
| `internal/app/config/config.go` | built-in client ID/secret + prioritas (built-in → env → config); `instance_id`/`inst_secret` otomatis; field `relay_url` |
| `internal/app/handlers/oauth.go` | `redirect_uri` = relay; state = HMAC payload; return URL instance ikut di state |
| `internal/app/handlers/oauth_callback.go` | terima `code` dari relay; verifikasi HMAC + nonce + exp; sisanya sama (exchange, email, simpan token) |
| `internal/app/handlers/settings.go` | jangan tampilkan secret bawaan; sembunyikan field client bila mode bawaan |
| `internal/app/server.go` | rute callback tambahan bila perlu (mis. `/api/auth/google/relay`) |
| `static/app.js` | pesan "memakai kredensial bawaan" + status relay |
| `oauth_config.example.json` | dokumentasi `relay_url`, `instance_id`, `inst_secret` |

---

## 6. Kepatuhan kebijakan Google

| Persyaratan | Dipenuhi? | Catatan |
|---|---|---|
| Representasi identitas akurat | ⚠️ | Consent screen menampilkan **nama app developer**, bukan user |
| Kredensial client dirahasiakan | ❌/⚠️ | Secret Web client di binary publik, **atau** relay melihat token |
| Scope minimal & akurat | ✅ | `drive` memang dibutuhkan pooling |
| Verifikasi brand | ⚠️ | Harus, di sisi developer |
| Restricted scope verification | ⚠️ | Harus, di sisi developer |
| Security assessment tahunan (CASA) | ⚠️ | Wajib karena "third-party server" |
| Privacy policy | ⚠️ | Wajib, di sisi developer |
| User Data Policy | ⚠️ | Penanganan data Google user oleh relay |

**Risiko utama:** pola "proxy/relay authorization code" bisa dianggap
melanggar kebijakan Google. Ini **risiko nyata**, bukan kepastian, tapi cukup
besar untuk menggagalkan verifikasi.

---

## 7. Konsekuensi kuota & dependensi

- **Kuota bersama:** semua instalasi memakai quota project developer
  (1.000.000 unit/menit; 1 TB/hari per project). Satu instalasi yang berat bisa
  mempengaruhi yang lain. Batas harian **tidak bisa dinaikkan**.
- **Per user per project:** 325.000 unit/menit — per akun Google, jadi pooling
  12 akun tetap punya headroom per akun.
- **Revocation global:** Google mencabut client developer → **semua** instalasi
  mati sekaligus.
- **Abuse:** satu user abuse → project developer kena sanksi → semua instalasi
  terdampak.
- **Availability:** relay down → semua instalasi tidak bisa connect akun. Butuh
  SLA / backup / status page.
- **Domain migration:** user ganti domain → `return_url` berubah → perlu
  re-registrasi instance di relay.

---

## 8. Langkah Google Cloud Console (sisi developer)

1. Buat project di [console.cloud.google.com](https://console.cloud.google.com).
2. **APIs & Services → Library** → cari **Google Drive API** → Enable.
3. **OAuth consent screen** → External → isi nama app (mis. "XArchive"),
   support email, home page, **privacy policy URL**.
4. **Scopes for Google APIs** → tambahkan
   `https://www.googleapis.com/auth/drive`.
5. **Credentials → Create Credentials → OAuth client ID → Web application**.
6. **Authorized redirect URI:** `https://<relay-domain>/api/auth/google/callback`
   (bukan domain user).
7. Catat **Client ID** + **Client Secret**.
8. Ajukan **verifikasi** (brand + restricted scope). Siapkan:
   - privacy policy,
   - bukti kepemilikan domain relay,
   - **security assessment CASA** oleh assessor Google-approved,
   - proses recertification tiap 12 bulan.
9. Siapkan relay server (HTTPS, logging minimal, rate limit, instance registry).
10. Monitor kuota project.

---

## 9. Risiko terbuka

1. **Verifikasi ditolak** — pola relay/proxy bisa ditolak Google.
2. **Client secret di binary** — melanggar "keep credentials confidential".
3. **Relay = target serangan** — melihat authorization code every user.
4. **Single point of failure** — relay down = semua instalasi gagal connect.
5. **Global revocation** — satu masalah = semua instalasi mati.
6. **Kuota bersama** — 1 TB/hari per project tidak bisa dinaikkan.
7. **Beban legal** — privacy policy + User Data Policy + assessor tahunan.
8. **Transparansi** — consent screen bukan milik user; user harus mempercayai
   developer.
9. **Fallback** — bila user ingin memakai client sendiri, bagaimana bercabang?
10. **Rotasi secret** — bagaimana bila client secret developer dirotasi?
11. **Relay return_url** — open redirector bila validasi longgar.

---

## 10. Rekomendasi

**Prioritas Anda: resmi, aman, stabil, mudah — di atas zero-config yang
berisiko.** Berdasarkan itu:

1. **Utama — Wizard setup terpandu (opsi E).** User tetap membuat client sendiri
   **sekali** (5 menit), tapi panel memandu langkah demi langkah + validasi
   (cek scope, cek redirect URI cocok, test koneksi). Hasil: tanpa beban
   compliance, quota per user, jalan di domain apa pun, sesuai kebijakan Google.
2. **Khusus instalasi lokal — loopback (opsi C).** Native client + PKCE,
   `http://127.0.0.1:{port}`, tanpa secret, tanpa console. Hanya untuk browser
   yang di mesin yang sama dengan server.
3. **Zero-config penuh (opsi B) — hanya bila Anda siap jadi "OAuth provider".**
   Butuh: relay server, privacy policy, verifikasi + CASA tahunan, SLA, monitoring
   kuota, dan toleransi risiko verifikasi ditolak. **Proyek besar, bukan perubahan
   kecil.** Sebelum menulis kode, ajukan dulu pertanyaan ke Google / minta
   pre-approval untuk pola relay.
4. **Model sekarang (opsi F)** tetap valid dan aman; tidak ada kewajiban mengubahnya.

---

## 11. Keputusan yang diminta

Pilih arah yang ingin diambil (detail implementasi baru disusun setelah ini):

- **A. Zero-config penuh (relay pusat)** — saya siapkan rencana implementasi
  lengkap (relay + integrasi), dengan semua risiko di atas.
- **B. Wizard setup terpandu** — saya bangun wizard di panel admin untuk memandu
  user membuat client sendiri dengan aman.
- **C. Mode loopback lokal** — native client + PKCE untuk instalasi localhost.
- **D. Tidak ada perubahan** — pertahankan model manual seperti sekarang.

> Catatan: pilihan A memerlukan keputusan tambahan tentang siapa yang menjalankan
> relay dan bagaimana model token (embedded secret vs relay token broker).
