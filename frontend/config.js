/**
 * Konfigurasi Runtime Web Dashboard SOC UEBA Sentinel v3.0
 * - Lokal   : API_BASE kosong (otomatis ke http://localhost:8000/api/v1), DEPLOY_PORTAL_URL = http://127.0.0.1:3001.
 * - Netlify : API_BASE = "https://api.domainanda.com/api/v1", DEPLOY_PORTAL_URL = "https://deploy.domainanda.com".
 */
window.UEBA_CONFIG = {
  API_BASE: "https://manager.tailcbb0f7.ts.net/api/v1",
  DEPLOY_PORTAL_URL: "https://ueba-vmuz.netlify.app/",
  DEFAULT_MANAGER_IP: "100.64.0.10",
  DEFAULT_TIMEZONE: "Asia/Makassar"
};
