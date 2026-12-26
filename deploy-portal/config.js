/**
 * Konfigurasi Runtime Portal Deployment Terpisah (UEBA Sentinel v3.0 — Opsi 1)
 * - Mode Luring / Lokal (localhost / 127.0.0.1) : otomatis ke http://127.0.0.1:8000/api/v1 & http://127.0.0.1:3000.
 * - Mode VPS Manager (same-origin Tailscale)    : otomatis ke /api/v1 & /.
 * - Mode Produksi / Netlify (fallback)          : otomatis memakai URL VPS Tailscale Funnel.
 */
const _isDeployLocalHost = ["localhost", "127.0.0.1"].includes(window.location.hostname);
const _isDeployManagerHost = window.location.hostname === "manager.tailcbb0f7.ts.net";

window.UEBA_DEPLOY_CONFIG = {
  API_BASE: _isDeployLocalHost
    ? "http://127.0.0.1:8000/api/v1"
    : _isDeployManagerHost
      ? `${window.location.origin}/api/v1`
      : "https://manager.tailcbb0f7.ts.net/api/v1",
  SOC_DASHBOARD_URL: _isDeployLocalHost
    ? "http://127.0.0.1:3000"
    : _isDeployManagerHost
      ? "/"
      : "https://manager.tailcbb0f7.ts.net/",
  // Biarkan kosong agar IP Tailscale & Publik VPS selalu diambil dinamis dari .env Backend setelah login JWT
  DEFAULT_MANAGER_IP: "",
  DEFAULT_TIMEZONE: "Asia/Makassar"
};
