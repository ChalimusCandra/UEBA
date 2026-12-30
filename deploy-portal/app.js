/**
 * UEBA Sentinel v3.0 — Isolated Endpoint Onboarding & Installer Portal Controller
 * Berjalan pada situs terpisah (deploy.domainanda.com) dengan autentikasi mandiri
 * Self-Hosted JWT (HS256) + RBAC (role: deploy_operator / soc_analyst) tanpa kartu kredit.
 */

const CFG = window.UEBA_DEPLOY_CONFIG || {};
const _urlApiParam = new URLSearchParams(window.location.search).get("api");
const _cfgApiBase = (CFG.API_BASE ? String(CFG.API_BASE) : "").trim();
const _storedApiBase = (localStorage.getItem("ueba_deploy_api_base") || "").trim();
const API_HOST = window.location.hostname === "localhost" ? "localhost" : "127.0.0.1";
let ACTIVE_API_BASE = (_urlApiParam || _cfgApiBase || _storedApiBase || `http://${API_HOST}:8000/api/v1`).replace(/\/+$/, "");

let deployJwtToken = sessionStorage.getItem("ueba_deploy_jwt") || "";
let deployCurrentUser = null;
let selectedDeployOs = "linux";
let selectedNetworkMode = "tailscale";
let heartbeatUserTouched = false;
let deployServerDefaults = {
  manager_tailscale_ip: "",
  manager_public_host: "",
  public_mode_available: false
};
let latestBundle = null;

function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const el = document.createElement("div");
  const cls =
    type === "success" ? "toast-success" :
    type === "warn" ? "toast-warn" :
    type === "error" ? "toast-error" : "toast-info";
  el.className = `toast ${cls} pointer-events-auto`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transition = "opacity 0.25s ease";
    setTimeout(() => el.remove(), 260);
  }, 3600);
}

function getDeployJwt() {
  return (deployJwtToken || sessionStorage.getItem("ueba_deploy_jwt") || "").trim();
}

function getNormalizedApiBase() {
  const inp = (document.getElementById("dep-api-base")?.value || "").trim().replace(/\/+$/, "");
  if (!inp) return ACTIVE_API_BASE;
  return inp.endsWith("/api/v1") ? inp : `${inp}/api/v1`;
}

function showDeployLoginOverlay(errMsg = "") {
  const ov = document.getElementById("deploy-auth-overlay");
  if (ov) ov.classList.remove("hidden");
  const bar = document.getElementById("dep-session-bar");
  if (bar) bar.classList.add("hidden");
  const errEl = document.getElementById("deploy-login-error");
  if (errEl) {
    if (errMsg) {
      errEl.textContent = errMsg;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
  }
}

function hideDeployLoginOverlay(userObj) {
  deployCurrentUser = userObj || deployCurrentUser;
  const ov = document.getElementById("deploy-auth-overlay");
  if (ov) ov.classList.add("hidden");
  const bar = document.getElementById("dep-session-bar");
  const pill = document.getElementById("dep-auth-user-pill");
  if (bar) bar.classList.remove("hidden");
  if (pill && deployCurrentUser) {
    pill.textContent = `${deployCurrentUser.username} · ${deployCurrentUser.role}`;
  }
}

async function restoreDeploySession() {
  const tok = getDeployJwt();
  if (!tok) {
    showDeployLoginOverlay();
    return false;
  }
  try {
    const res = await fetch(`${getNormalizedApiBase()}/auth/me`, {
      headers: { Authorization: `Bearer ${tok}` }
    });
    if (!res.ok) throw new Error("Sesi tidak valid");
    const data = await res.json();
    if (!data.user || !["deploy_operator", "soc_analyst", "super_admin"].includes(data.user.role)) {
      throw new Error("Peran akun tidak memiliki akses Portal Deployment.");
    }
    hideDeployLoginOverlay(data.user);
    await loadDeployDefaults();
    return true;
  } catch {
    deployJwtToken = "";
    sessionStorage.removeItem("ueba_deploy_jwt");
    showDeployLoginOverlay();
    return false;
  }
}

async function handleDeployLogout() {
  const tok = getDeployJwt();
  if (tok) {
    try {
      await fetch(`${getNormalizedApiBase()}/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}` }
      });
    } catch {
      // Abaikan galat jaringan saat logout
    }
  }
  deployJwtToken = "";
  deployCurrentUser = null;
  sessionStorage.removeItem("ueba_deploy_jwt");
  showDeployLoginOverlay();
  showToast("Anda telah keluar dari Portal Deployment.", "info");
}

async function checkApiHealth() {
  const dot = document.getElementById("dot-api");
  const txt = document.getElementById("status-api");
  const apiBase = getNormalizedApiBase();
  try {
    const res = await fetch(`${apiBase}/health`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (dot) dot.style.background = "#10b981";
    if (txt) txt.textContent = `API · ${data.version || "v3.0"} (Online)`;
  } catch {
    if (dot) dot.style.background = "#dc2626";
    if (txt) txt.textContent = "API · Offline";
  }
}

function syncWindowsSensorBadge() {
  const checked = Boolean(document.getElementById("dep-include-sysmon")?.checked);
  const badge = document.getElementById("dep-win-sensor-badge");
  if (!badge) return;
  badge.className = checked ? "badge badge-info shrink-0" : "badge badge-ok shrink-0";
  badge.textContent = checked ? "Full (+ Auto-Sysmon)" : "Native Only";
}

function syncHeartbeatUi() {
  const hbInput = document.getElementById("dep-include-heartbeat");
  const badge = document.getElementById("dep-hb-badge");
  const warn = document.getElementById("dep-hb-public-warn");
  const checked = Boolean(hbInput?.checked);
  if (badge) {
    badge.className = checked ? "badge badge-ok shrink-0" : "badge badge-warn shrink-0";
    badge.textContent = checked ? "Heartbeat 60s" : "Nonaktif";
  }
  if (warn) {
    warn.classList.toggle("hidden", selectedNetworkMode !== "public");
  }
}

function selectDeployOs(osType) {
  selectedDeployOs = osType === "windows" ? "windows" : "linux";
  document.querySelectorAll(".deploy-os-card").forEach(card => {
    const active = card.getAttribute("data-deploy-os") === selectedDeployOs;
    card.classList.toggle("active-blue", active);
  });
  const winBox = document.getElementById("dep-windows-sensor-box");
  if (winBox) winBox.classList.toggle("hidden", selectedDeployOs !== "windows");
  syncWindowsSensorBadge();
  const grpEl = document.getElementById("dep-group-name");
  const nameEl = document.getElementById("dep-agent-name");
  if (grpEl) grpEl.value = selectedDeployOs === "linux" ? "linux-group" : "windows-group";
  if (nameEl && (nameEl.value === "LIN-NEW-02" || nameEl.value === "WIN-NEW-02")) {
    nameEl.value = selectedDeployOs === "linux" ? "LIN-NEW-02" : "WIN-NEW-02";
  }
}

function selectNetworkMode(mode) {
  selectedNetworkMode = mode === "public" ? "public" : "tailscale";
  document.querySelectorAll(".deploy-net-card").forEach(card => {
    const cardMode = card.getAttribute("data-network-mode");
    const isTarget = cardMode === selectedNetworkMode;
    card.classList.toggle("active-green", isTarget && selectedNetworkMode === "tailscale");
    card.classList.toggle("active-amber", isTarget && selectedNetworkMode === "public");
  });
  const mgrEl = document.getElementById("dep-manager-ip");
  if (mgrEl) {
    const autoHost = selectedNetworkMode === "public"
      ? (deployServerDefaults.manager_public_host || "Belum diatur di .env")
      : (deployServerDefaults.manager_tailscale_ip || "Otomatis (.env)");
    mgrEl.placeholder = `Auto: ${autoHost}`;
  }
  if (!heartbeatUserTouched) {
    const hbInput = document.getElementById("dep-include-heartbeat");
    if (hbInput) hbInput.checked = selectedNetworkMode === "tailscale";
  }
  syncHeartbeatUi();
}

async function loadDeployDefaults() {
  const tok = getDeployJwt();
  if (!tok) return;
  try {
    const res = await fetch(`${getNormalizedApiBase()}/agents/deploy-defaults`, {
      headers: { Authorization: `Bearer ${tok}` }
    });
    if (!res.ok) return;
    const data = await res.json();
    deployServerDefaults = {
      manager_tailscale_ip: data.manager_tailscale_ip || "",
      manager_public_host: data.manager_public_host || "",
      public_mode_available: Boolean(data.public_mode_available)
    };
    const tsBadge = document.getElementById("dep-net-tailscale-ip");
    const pubBadge = document.getElementById("dep-net-public-ip");
    if (tsBadge) tsBadge.textContent = deployServerDefaults.manager_tailscale_ip || "Otomatis (.env)";
    if (pubBadge) {
      pubBadge.textContent = deployServerDefaults.manager_public_host || "Belum diisi (.env)";
    }
    selectNetworkMode(selectedNetworkMode);
  } catch {
    // Abaikan jika backend sedang offline
  }
}

async function generateOttBundle() {
  const btn = document.getElementById("btn-generate-ott");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Generating OTT...";
  }
  const apiBase = getNormalizedApiBase();
  const publicRoot = apiBase.replace(/\/api\/v1$/, "");
  try {
    const customOverride = (document.getElementById("dep-manager-ip")?.value || "").trim();
    const includeSysmon = selectedDeployOs === "windows" && Boolean(document.getElementById("dep-include-sysmon")?.checked);
    const includeHeartbeat = Boolean(document.getElementById("dep-include-heartbeat")?.checked);
    const payload = {
      agent_name: (document.getElementById("dep-agent-name")?.value || "LIN-NEW-02").trim(),
      os_type: selectedDeployOs,
      network_mode: selectedNetworkMode,
      include_sysmon: includeSysmon,
      include_heartbeat: includeHeartbeat,
      manager_ip: customOverride || null,
      group_name: (document.getElementById("dep-group-name")?.value || "").trim() || null,
      timezone: (document.getElementById("dep-timezone")?.value || "Asia/Makassar").trim(),
      ttl_minutes: parseInt(document.getElementById("dep-ttl")?.value || "15", 10) || 15,
      public_api_base: publicRoot
    };
    const res = await fetch(`${apiBase}/agents/deploy-token`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${getDeployJwt()}`
      },
      body: JSON.stringify(payload)
    });
    if (res.status === 401) {
      deployJwtToken = "";
      sessionStorage.removeItem("ueba_deploy_jwt");
      showDeployLoginOverlay("Sesi login Anda berakhir. Silakan login kembali.");
      return;
    }
    const data = await res.json();
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${data.detail || "Permintaan OTT ditolak"}`);

    latestBundle = data;
    document.getElementById("deploy-output-box").classList.remove("hidden");
    const modeLabel = (data.network_mode || selectedNetworkMode).toUpperCase();
    const sensorLabel =
      data.sensor_mode === "windows_full_sysmon" ? "Full Sensor (+ Auto-Sysmon)" :
      data.sensor_mode === "windows_native" ? "Native Only (4688+CmdLine, 4104, 6416)" :
      "Linux auditd (ueba.rules)";
    const hbLabel = data.include_heartbeat ? "Heartbeat 60s (Auto-Key)" : "Nonaktif";
    document.getElementById("dep-ott-meta").textContent =
      `Agent: ${data.agent_name} (${data.os_type.toUpperCase()}) · Sensor: ${sensorLabel} · Monitor VM: ${hbLabel} · Jalur: ${modeLabel} (${data.manager_ip}) · Group: ${data.group_name} · Berlaku s/d ${data.expires_at_utc} (Single-Use)`;
    document.getElementById("dep-cli-primary").textContent = data.cli_command;
    document.getElementById("dep-cli-alt").textContent = data.cli_command_alt;
    document.getElementById("dep-script-preview").textContent = data.script_preview;
    const uninstEl = document.getElementById("dep-uninstall-cmd");
    if (uninstEl) uninstEl.textContent = data.uninstall_command || "--";

    showToast(`OTT siap untuk ${data.agent_name} via ${modeLabel} (${data.manager_ip}).`, "success");
    await checkApiHealth();
  } catch (e) {
    showToast(`Gagal menerbitkan OTT: ${e.message}`, "error");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Generate OTT & Bootstrap";
    }
  }
}

// ============================================================================
// DUAL-THEME CONTROLLER (LIGHT / DARK — Selaras dengan SOC Dashboard)
// ============================================================================
function getActiveTheme() {
  return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
}

function syncThemeToggleButtons(theme) {
  const isDark = theme === "dark";
  document.querySelectorAll(".theme-toggle-btn").forEach(btn => {
    const sun = btn.querySelector(".theme-icon-sun");
    const moon = btn.querySelector(".theme-icon-moon");
    const label = btn.querySelector(".theme-toggle-label");
    if (sun) sun.classList.toggle("hidden", !isDark);
    if (moon) moon.classList.toggle("hidden", isDark);
    if (label) label.textContent = isDark ? "Terang" : "Gelap";
    btn.setAttribute("aria-pressed", isDark ? "true" : "false");
    btn.setAttribute("title", isDark ? "Beralih ke mode terang (Light)" : "Beralih ke mode gelap (Dark)");
  });
}

function applyTheme(theme, persist = true) {
  const next = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", next);
  document.documentElement.style.colorScheme = next;
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", next === "dark" ? "#0b101b" : "#f4f6fa");
  if (persist) {
    try { localStorage.setItem("ueba_theme", next); } catch (e) {}
  }
  syncThemeToggleButtons(next);
}

function initDeployThemeToggle() {
  syncThemeToggleButtons(getActiveTheme());
  document.querySelectorAll(".theme-toggle-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      applyTheme(getActiveTheme() === "dark" ? "light" : "dark", true);
    });
  });
}

document.addEventListener("DOMContentLoaded", async () => {
  initDeployThemeToggle();
  const apiInput = document.getElementById("dep-api-base");
  if (apiInput) {
    apiInput.value = ACTIVE_API_BASE.replace(/\/api\/v1$/, "");
    apiInput.addEventListener("change", () => {
      ACTIVE_API_BASE = getNormalizedApiBase();
      localStorage.setItem("ueba_deploy_api_base", ACTIVE_API_BASE);
      checkApiHealth();
    });
  }

  const mgrInput = document.getElementById("dep-manager-ip");
  if (mgrInput && CFG.DEFAULT_MANAGER_IP) mgrInput.value = CFG.DEFAULT_MANAGER_IP;
  const tzInput = document.getElementById("dep-timezone");
  if (tzInput && CFG.DEFAULT_TIMEZONE) tzInput.value = CFG.DEFAULT_TIMEZONE;

  const socLink = document.getElementById("link-soc-dashboard");
  if (socLink && CFG.SOC_DASHBOARD_URL) socLink.href = CFG.SOC_DASHBOARD_URL;

  document.getElementById("btn-dep-logout")?.addEventListener("click", handleDeployLogout);

  const depPassToggle = document.getElementById("btn-toggle-deploy-pass");
  const depPassInput = document.getElementById("deploy-login-pass");
  if (depPassToggle && depPassInput) {
    depPassToggle.addEventListener("click", () => {
      const showing = depPassInput.type === "text";
      depPassInput.type = showing ? "password" : "text";
      depPassToggle.setAttribute("aria-pressed", showing ? "false" : "true");
      depPassToggle.setAttribute("aria-label", showing ? "Tampilkan password" : "Sembunyikan password");
      depPassToggle.setAttribute("title", showing ? "Tampilkan password" : "Sembunyikan password");
      depPassToggle.querySelector(".eye-open")?.classList.toggle("hidden", !showing);
      depPassToggle.querySelector(".eye-closed")?.classList.toggle("hidden", showing);
    });
  }

  const loginForm = document.getElementById("deploy-login-form");
  if (loginForm) {
    loginForm.addEventListener("submit", async e => {
      e.preventDefault();
      const btn = document.getElementById("btn-deploy-login");
      const errEl = document.getElementById("deploy-login-error");
      if (errEl) errEl.classList.add("hidden");
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Memverifikasi...";
      }
      try {
        const username = (document.getElementById("deploy-login-user")?.value || "").trim();
        const password = document.getElementById("deploy-login-pass")?.value || "";
        const res = await fetch(`${getNormalizedApiBase()}/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, password, portal: "deploy" })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);

        deployJwtToken = data.access_token;
        sessionStorage.setItem("ueba_deploy_jwt", deployJwtToken);
        document.getElementById("deploy-login-pass").value = "";
        hideDeployLoginOverlay(data.user);
        await loadDeployDefaults();
        showToast(`Selamat datang di Portal Deployment, ${data.user.display_name || data.user.username}.`, "success");
      } catch (err) {
        if (errEl) {
          errEl.textContent = err.message;
          errEl.classList.remove("hidden");
        }
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = "Masuk ke Portal Deployment";
        }
      }
    });
  }

  document.querySelectorAll(".deploy-os-card").forEach(card => {
    card.addEventListener("click", () => selectDeployOs(card.getAttribute("data-deploy-os")));
  });
  document.querySelectorAll(".deploy-net-card").forEach(card => {
    card.addEventListener("click", () => selectNetworkMode(card.getAttribute("data-network-mode")));
  });
  document.getElementById("dep-include-sysmon")?.addEventListener("change", syncWindowsSensorBadge);
  document.getElementById("dep-include-heartbeat")?.addEventListener("change", () => {
    heartbeatUserTouched = true;
    syncHeartbeatUi();
  });
  selectDeployOs(selectedDeployOs);
  selectNetworkMode("tailscale");
  document.getElementById("btn-generate-ott")?.addEventListener("click", generateOttBundle);

  document.getElementById("btn-copy-uninstall")?.addEventListener("click", async () => {
    if (!latestBundle?.uninstall_command) return;
    try {
      await navigator.clipboard.writeText(latestBundle.uninstall_command);
      showToast("Perintah Clean Uninstall berhasil disalin.", "success");
    } catch {
      showToast("Clipboard tidak tersedia pada konteks ini.", "warn");
    }
  });

  document.getElementById("btn-copy-cli")?.addEventListener("click", async () => {
    if (!latestBundle?.cli_command) return;
    try {
      await navigator.clipboard.writeText(latestBundle.cli_command);
      showToast("Perintah CLI bootstrap (OTT) berhasil disalin.", "success");
    } catch {
      showToast("Clipboard tidak tersedia pada konteks ini.", "warn");
    }
  });

  document.getElementById("btn-download-script")?.addEventListener("click", () => {
    if (!latestBundle?.script_preview) return;
    const blob = new Blob([latestBundle.script_preview], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = latestBundle.filename || "install_agent.sh";
    a.click();
    URL.revokeObjectURL(url);
    showToast(`Skrip ${a.download} diunduh.`, "info");
  });

  await checkApiHealth();
  await restoreDeploySession();
});
