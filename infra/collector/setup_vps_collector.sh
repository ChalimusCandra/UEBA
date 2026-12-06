#!/usr/bin/env bash
# Instalasi 1x Collector UEBA 24/7 pada VPS Wazuh Manager (`manager`).
# Membaca /var/ossec/logs/archives/archives.json secara lokal & mengirim ke ueba-backend (:8000).
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Jalankan skrip ini dengan sudo: sudo bash $0" >&2
  exit 1
fi

REPO_DIR="${UEBA_REPO_DIR:-/opt/ueba-wazuh-system}"
ARCHIVES_FILE="/var/ossec/logs/archives/archives.json"
SERVICE_SRC="${REPO_DIR}/infra/collector/ueba-collector.service"
SERVICE_DST="/etc/systemd/system/ueba-collector.service"

if [[ ! -f "${REPO_DIR}/collector/collector_wazuh.py" ]]; then
  echo "[ERROR] Tidak menemukan ${REPO_DIR}/collector/collector_wazuh.py (jalankan git pull lebih dulu)." >&2
  exit 1
fi

if [[ ! -f "${REPO_DIR}/.env" ]] || ! grep -qE '^UEBA_API_KEY=.+$' "${REPO_DIR}/.env"; then
  echo "[ERROR] UEBA_API_KEY belum terkonfigurasi di ${REPO_DIR}/.env." >&2
  exit 1
fi

if [[ ! -f "${ARCHIVES_FILE}" ]]; then
  echo "[WARN] ${ARCHIVES_FILE} belum ditemukan; pastikan <logall_json>yes</logall_json> aktif di /var/ossec/etc/ossec.conf." >&2
fi

if [[ ! -f "${SERVICE_SRC}" ]]; then
  echo "[ERROR] Unit systemd tidak ditemukan di ${SERVICE_SRC}." >&2
  exit 1
fi

echo "[1/3] Memasang unit systemd ${SERVICE_DST}..."
install -m 0644 "${SERVICE_SRC}" "${SERVICE_DST}"
git -C "${REPO_DIR}" config core.fileMode false >/dev/null 2>&1 || true

echo "[2/3] Memverifikasi parser collector_wazuh.py..."
/usr/bin/python3 "${REPO_DIR}/collector/collector_wazuh.py" --help >/dev/null

echo "[3/3] Mengaktifkan dan menjalankan ueba-collector.service 24/7..."
systemctl daemon-reload
systemctl enable --now ueba-collector.service
systemctl restart ueba-collector.service
sleep 2
systemctl status ueba-collector.service --no-pager -l
echo "[OK] ueba-collector.service aktif! Log live: sudo journalctl -u ueba-collector.service -f"
