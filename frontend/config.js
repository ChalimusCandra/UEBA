/**
 * Konfigurasi Runtime Web Dashboard SOC UEBA Sentinel v3.0
 * - Mode Luring / Lokal (localhost / 127.0.0.1) : otomatis ke http://127.0.0.1:8000/api/v1 & http://127.0.0.1:3001.
 * - Mode VPS Manager (same-origin Tailscale)    : otomatis ke /api/v1 & /deploy/.
 * - Mode Produksi / Netlify (fallback)          : otomatis memakai URL VPS Tailscale Funnel.
 */
const _isLocalHost = ["localhost", "127.0.0.1"].includes(window.location.hostname);
const _isManagerHost = window.location.hostname === "manager.tailcbb0f7.ts.net";

window.UEBA_CONFIG = {
  API_BASE: _isLocalHost
    ? "http://127.0.0.1:8000/api/v1"
    : _isManagerHost
      ? `${window.location.origin}/api/v1`
      : "https://manager.tailcbb0f7.ts.net/api/v1",
  DEPLOY_PORTAL_URL: _isLocalHost
    ? "http://127.0.0.1:3001"
    : _isManagerHost
      ? "/deploy/"
      : "https://ueba-vmuz.netlify.app/",
  DEFAULT_MANAGER_IP: "100.64.0.10",
  DEFAULT_TIMEZONE: "Asia/Makassar"
};
