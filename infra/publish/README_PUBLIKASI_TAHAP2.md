# Panduan Publikasi Web Aman Tahap 2 — 100% Gratis Tanpa Kartu Kredit

Panduan ini menerapkan **2 situs Netlify gratis** dengan **Sistem Login Mandiri (*Self-Hosted JWT HS256 + RBAC*)** di Backend FastAPI serta **Tailscale Funnel** (atau ngrok Free) sehingga **tidak memerlukan kartu kredit maupun Cloudflare Zero Trust Access**.

## 1. Akun & Peran Login Mandiri (RBAC)
Backend secara otomatis membuat 2 akun awal di tabel SQLite `auth_users` (sandi disimpan dalam bentuk *hash* `PBKDF2-HMAC-SHA256` 200.000 iterasi):
1. **SOC Dashboard (`frontend/` — `https://ueba.domainanda.com`):**
   * Peran diizinkan: **`soc_analyst`** (bawaan lab: `admin_soc` / `SocAdmin#2026!`).
2. **Portal Deployment Terpisah (`deploy-portal/` — `https://deploy.domainanda.com`):**
   * Peran diizinkan: **`deploy_operator`** (bawaan lab: `deployer` / `DeployOps#2026!`) atau `soc_analyst`.
   * Akun `deploy_operator` otomatis ditolak (`403 Forbidden`) bila mencoba login ke SOC Dashboard atau membaca log forensik SOC.

> **Wajib saat Publikasi (`APP_ENV=public`):** Ganti `UEBA_JWT_SECRET`, `UEBA_SOC_ADMIN_PASS`, `UEBA_DEPLOY_USER_PASS`, `UEBA_API_KEY`, dan `UEBA_DEPLOY_KEY` di `.env` sebelum memublikasikan ke internet. Pada `APP_ENV=public`, `REQUIRE_AUTH_ON_READ` otomatis aktif (`true`) sehingga seluruh endpoint `GET` forensik terkunci di balik Login JWT.

## 2. Ekspos Backend FastAPI (`:8000`) ke HTTPS Publik Tanpa Kartu Kredit
Pilih salah satu metode **Rp 0 tanpa kartu kredit**:

### Opsi A — Tailscale Funnel *(Direkomendasikan, pakai akun Tailscale yang sama)*
1. Pastikan Tailscale sudah berjalan di laptop (`tailscale status`).
2. Aktifkan *Funnel* di Admin Console Tailscale (gratis tanpa kartu kredit), lalu jalankan:
   ```powershell
   tailscale funnel 8000
   ```
3. Anda langsung memperoleh alamat HTTPS permanen gratis, misalnya:
   `https://laptop-ueba.tail12345.ts.net`

### Opsi B — ngrok Free Static Domain
1. Buat akun ngrok gratis (tanpa kartu kredit) dan klaim 1 *static domain* gratis.
2. Jalankan: `ngrok http --domain=<domain-anda>.ngrok-free.app 8000`

## 3. Publikasi 2 Situs Statis di Netlify (Gratis)
1. **Netlify Site #1 (`https://ueba.domainanda.com` — folder `frontend/`):**
   Atur [frontend/config.js](file:///C:/Users/ANDRA/Documents/UEBA/ueba-wazuh-system/frontend/config.js):
   ```javascript
   window.UEBA_CONFIG = {
     API_BASE: "https://<HTTPS-TUNNEL-ANDA>/api/v1",
     DEPLOY_PORTAL_URL: "https://deploy.domainanda.com",
     DEFAULT_MANAGER_IP: "100.x.y.z",
     DEFAULT_TIMEZONE: "Asia/Makassar"
   };
   ```
2. **Netlify Site #2 (`https://deploy.domainanda.com` — folder `deploy-portal/`):**
   Atur [deploy-portal/config.js](file:///C:/Users/ANDRA/Documents/UEBA/ueba-wazuh-system/deploy-portal/config.js):
   ```javascript
   window.UEBA_DEPLOY_CONFIG = {
     API_BASE: "https://<HTTPS-TUNNEL-ANDA>/api/v1",
     SOC_DASHBOARD_URL: "https://ueba.domainanda.com",
     DEFAULT_MANAGER_IP: "100.x.y.z",
     DEFAULT_TIMEZONE: "Asia/Makassar"
   };
   ```
3. Atur `.env` di laptop:
   ```env
   APP_ENV=public
   REQUIRE_AUTH_ON_READ=true
   UEBA_JWT_SECRET=<ACAK_64_KARAKTER>
   UEBA_API_KEY=<ACAK_32_KARAKTER>
   UEBA_DEPLOY_KEY=<ACAK_32_KARAKTER_BERBEDA>
   CORS_ALLOWED_ORIGINS=https://ueba.domainanda.com,https://deploy.domainanda.com
   PUBLIC_API_BASE_URL=https://<HTTPS-TUNNEL-ANDA>
   ```
