# Unified Cross-OS Incremental Collector (`collector_wazuh.py`)

Skrip *collector* ini membaca `/var/ossec/logs/archives/archives.json` secara ***read-only* & incremental** (pelacakan `inode + byte-offset` serta pemulihan `.1` saat `logrotate`), mengelompokkan telemetri ke **window 1 jam (`Asia/Makassar`)** menggunakan kontrak simetris **Opsi W-1 (18 Fitur Linux ↔ 18 Fitur Windows v3.0)**, lalu mengirimkannya ke `POST /api/v1/detect/evaluate`.

---

## Mode A — Otomatis 24/7 di VPS `manager` *(Direkomendasikan)*

Karena `wazuh-manager` (`archives.json`) dan `ueba-backend` (`:8000`) keduanya berjalan 24/7 di VPS `manager` (`/opt/ueba-wazuh-system`), memasang layanan **`ueba-collector.service`** di VPS membuat aktivitas normal `LIN-AZURE-01` maupun sesi uji `--run-session-now` otomatis muncul di Web SOC Dashboard dalam **<= 2 menit** tanpa perlu laptop menyala.

1. Pastikan commit terbaru sudah di-`push` ke GitHub (otomatis di-pull ke `/opt/ueba-wazuh-system` oleh [deploy-vps.yml](file:///../.github/workflows/deploy-vps.yml)), atau jalankan `git pull` di VPS.
2. Jalankan skrip instalasi satu kali di terminal VPS:
   ```bash
   cd /opt/ueba-wazuh-system
   sudo bash infra/collector/setup_vps_collector.sh
   ```
3. Pantau eksekusi *collector* 24/7 di VPS:
   ```bash
   sudo systemctl status ueba-collector.service --no-pager
   sudo journalctl -u ueba-collector.service -f
   ```

---

## Mode B — Menjalankan dari Laptop Windows via SSH Tailscale *(Opsional)*

Apabila ingin menarik log dari laptop atau mengevaluasi ke backend lokal:

1. **Di VPS (1x saja),** izinkan user SSH membaca `archives.json` tanpa `sudo`:
   ```bash
   sudo usermod -aG wazuh $USER
   ```
2. **Di Laptop (PowerShell atau klik ganda [start_collector.bat](file:///../start_collector.bat)):**
   ```powershell
   cd C:\Users\ANDRA\Documents\UEBA\ueba-wazuh-system
   python collector/collector_wazuh.py --once --include-current-hour --vps-user <user_vps> --vps-host 100.124.135.118 --api-url https://manager.tailcbb0f7.ts.net
   ```
   *(Ganti `--api-url` menjadi `http://127.0.0.1:8000` jika memakai backend lokal laptop, atau tambahkan `--api-key <UEBA_API_KEY_VPS>` jika kunci `.env` VPS berbeda dari laptop).*

---

## Pengujian Lokal Tanpa VPS (`--local-file`)

```powershell
python collector/collector_wazuh.py --once --local-file datasets/wazuh_archives_raw.jsonl --include-current-hour --dry-run
```
