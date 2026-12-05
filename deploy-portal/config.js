/**
 * Konfigurasi Runtime Portal Deployment Terpisah (UEBA Sentinel v3.0 — Opsi 1)
 * - Lokal    : biarkan API_BASE kosong (otomatis ke http://127.0.0.1:8000/api/v1) & SOC_DASHBOARD_URL ke http://127.0.0.1:3000.
 * - Netlify  : isi API_BASE = "https://api.domainanda.com/api/v1" dan SOC_DASHBOARD_URL = "https://ueba.domainanda.com".
 */
window.UEBA_DEPLOY_CONFIG = {
  API_BASE: "https://manager.tailcbb0f7.ts.net/api/v1",
  SOC_DASHBOARD_URL: "http://127.0.0.1:3000",
  // Biarkan kosong agar IP Tailscale & Publik VPS selalu diambil dinamis dari .env Backend setelah login JWT
  DEFAULT_MANAGER_IP: "",
  DEFAULT_TIMEZONE: "Asia/Makassar"
};
