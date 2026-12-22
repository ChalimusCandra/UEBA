/**
 * Konfigurasi Runtime Portal Deployment Terpisah (UEBA Sentinel v3.0 — Opsi 1)
 * - Mode Luring / Lokal (localhost / 127.0.0.1) : otomatis ke http://127.0.0.1:8000/api/v1 & http://127.0.0.1:3000.
 * - Mode Produksi / Netlify                     : otomatis memakai URL VPS Tailscale Funnel / domain produksi.
 */
const _isDeployLocalHost = ["localhost", "127.0.0.1"].includes(window.location.hostname);

window.UEBA_DEPLOY_CONFIG = {
  API_BASE: _isDeployLocalHost
    ? "http://127.0.0.1:8000/api/v1"
    : "https://manager.tailcbb0f7.ts.net/api/v1",
  SOC_DASHBOARD_URL: "http://127.0.0.1:3000",
  // Biarkan kosong agar IP Tailscale & Publik VPS selalu diambil dinamis dari .env Backend setelah login JWT
  DEFAULT_MANAGER_IP: "",
  DEFAULT_TIMEZONE: "Asia/Makassar"
};
