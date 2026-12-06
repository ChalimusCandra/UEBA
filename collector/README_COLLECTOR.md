# Unified Cross-OS Incremental Collector (`collector_wazuh.py`)

Skrip *collector* ini membaca `/var/ossec/logs/archives/archives.json` secara ***read-only* & incremental** (pelacakan `inode + byte-offset` agar kebal terhadap `logrotate` harian dan tidak menyalin ulang file ratusan MB) melalui jalur privat Tailscale, mengelompokkan telemetri ke **window 1 jam (`Asia/Makassar`)** menggunakan kontrak simetris **Opsi W-1 (18 Fitur Linux ↔ 18 Fitur Windows v3.0)**, lalu mengirimkannya ke `POST /api/v1/detect/evaluate`.

> **Catatan Arsitektur (Opsi A):** Jalankan collector ini di **Laptop Utama (16 GB RAM)** bersamaan dengan FastAPI Backend (`uvicorn backend.main:app`). Endpoint `LIN-AZURE-01` yang sedang merekam aktivitas normal 24/7 **tidak perlu diubah atau dihentikan sama sekali**.

---

## 1. Persiapan Satu Kali di VPS Wazuh Manager (`100.124.135.118`)

Agar user SSH non-root di VPS dapat membaca `/var/ossec/logs/archives/archives.json` secara *read-only* tanpa perlu `sudo` di setiap panggilan SSH, masukkan user SSH VPS Anda (mis. `ubuntu` atau user Tailscale Anda) ke grup `wazuh`:

```bash
sudo usermod -aG wazuh $USER
```

Putuskan lalu sambungkan kembali sesi SSH (atau verifikasi izin baca langsung dari laptop):

```powershell
ssh ubuntu@100.124.135.118 "stat -Lc '%i %s' /var/ossec/logs/archives/archives.json"
```

---

## 2. Verifikasi Awal (*Dry-Run*) & Pengambilan Data Perdana dari Laptop

Pastikan Backend FastAPI sedang aktif di Laptop (`http://127.0.0.1:8000`), dan `.env` pada folder `ueba-wazuh-system/` sudah memiliki `UEBA_API_KEY`.

1. **Uji *Dry-Run* (tanpa menulis database / state):**
   ```powershell
   cd C:\Users\ANDRA\Documents\UEBA\ueba-wazuh-system
   python collector/collector_wazuh.py --once --include-current-hour --dry-run --vps-user ubuntu --vps-host 100.124.135.118
   ```
   *(Ganti `ubuntu` jika username SSH VPS Anda berbeda, atau tambahkan `--ssh-key ..\manager_key.pem` jika menggunakan kunci `.pem` khusus).*

2. **Tarik Log `LIN-AZURE-01` agar Langsung Tampil di Web SOC Dashboard:**
   ```powershell
   cd C:\Users\ANDRA\Documents\UEBA\ueba-wazuh-system
   python collector/collector_wazuh.py --once --include-current-hour --vps-user ubuntu --vps-host 100.124.135.118
   ```
   *Flag `--include-current-hour` mengevaluasi jendela jam yang sedang berjalan sehingga aktivitas `lin_user01`–`lin_user03` langsung masuk ke SQLite & Dashboard SOC (aman diulang karena database melakukan `ON CONFLICT DO UPDATE` yang idempoten per `(agent_id, user_id, window_start)`).*

3. **Mode Daemon Berkelanjutan (Tiap 5 Menit di Laptop):**
   ```powershell
   cd C:\Users\ANDRA\Documents\UEBA\ueba-wazuh-system
   python collector/collector_wazuh.py --daemon --interval 300 --include-current-hour --vps-user ubuntu --vps-host 100.124.135.118
   ```
   Jika laptop dimatikan semalaman dan dinyalakan keesokan paginya, `collector_wazuh.py` otomatis mengejar seluruh jam yang terlewat dari posisi `byte_offset` terakhir (termasuk membaca sisa `.1` bila `logrotate` telah menggulung berkas di tengah malam).

---

## 3. Pengujian Lokal Tanpa VPS (`--local-file`)

Untuk menguji parser Windows v3.0 18F maupun Linux 18F memakai berkas contoh lokal:

```powershell
python collector/collector_wazuh.py --once --local-file datasets/wazuh_archives_raw.jsonl --include-current-hour --dry-run
```
