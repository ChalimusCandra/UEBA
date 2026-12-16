# Panduan Endpoint Windows v3.0 (Opsi W-1 · 18 Fitur)

Direktori `infra/windows_agent/` menyediakan paket pembangkit telemetri Windows v3.0 yang **rendah noise**, mendukung **VirtualBox On-Demand** sekaligus **Windows VPS 24/7**, dan selaras 100% dengan kontrak **Opsi W-1 (18 Fitur Windows v3.0)**.

---

## 1. Isi Paket & Peran Berkas

| Berkas | Fungsi |
| :--- | :--- |
| `sysmon_ueba_v3.xml` | Konfigurasi Sysmon (EID `1, 3, 11, 13, 15, 22`) dengan filter *noise* `\Temp\` `.tmp/.log`, folder update Windows, Defender/Wazuh/OpenSSH loopback, serta MOTW `Zone.Identifier`. |
| `setup_win_agent.ps1` | Provisioning idempoten: timezone UTC+08, 5 akun (`user_01`–`user_05`), workspace `C:\UEBA-Lab`, **NTFS Deny + SACL (`4656`/`4663`)**, `auditpol` (termasuk Plug and Play `6416`), `ProcessCreationIncludeCmdLine`, **PowerShell Script Block Logging (`4104`)**, Sysmon, OpenSSH loopback (`127.0.0.1`), dan blokir Firewall TCP 22 eksternal. |
| `ueba_windows_daemon.py` | Simulator aktivitas normal berbasis **CMU GHOSTS** + *Block-Based Mid-Day Aware Planner*, pengayaan **Opsi A** (*headless* `msedge.exe`/`soffice.exe`, berkas `.xlsx`/`.docx`/`.pdf` berprofil terisolasi Session 0 + fallback OOXML), serta listener lokal fallback `127.0.0.1:8085` (mode CLI: `--preflight`, `--dry-run-plan`, `--run-session-now`, `--run-batch`, `--daemon`, opsional `--skip-opsi-a`). |
| `register_windows_task.ps1` | Helper Scheduled Task opsional (`-Install` / `-Uninstall` / `-Status`) untuk mendaftarkan **`UEBAWindowsActivityDaemon`** & **`UEBAWinLocalHealthServer`** (`127.0.0.1:8085`) saat berjalan **24/7 di Windows VPS**. |

---

## 2. Prasyarat di VM Windows & Wazuh Manager

1. **Python 3.10+ (Install for all users + Add to PATH)** agar dapat dipanggil di dalam sesi OpenSSH oleh `user_01`–`user_05`.
2. **Sysmon64.exe** (Sysinternals) ditempatkan di `C:\Tools\Sysmon\Sysmon64.exe` (atau bersama skrip ini) sebelum menjalankan `setup_win_agent.ps1`.
3. **(Opsional untuk Pengayaan Opsi A penuh pada `General_Staff`):**
   - `msedge.exe` (Microsoft Edge bawaan Windows, otomatis dideteksi; fallback ke `chrome.exe` jika ada).
   - **LibreOffice (`soffice.exe`)** di `C:\Program Files\LibreOffice\program\soffice.exe` untuk konversi `.xlsx -> .pdf` *headless* (bila tidak terpasang, langkah dilewati aman tanpa error).
   - `openpyxl` & `python-docx` (dapat dipasang otomatis via parameter `-InstallOpsiADeps`; bila tidak terpasang, daemon otomatis memakai generator OOXML bawaan Python).
4. **Wazuh Agent (`WazuhSvc`)** sudah terdaftar ke grup **`windows-group`** sehingga menerima kebijakan [`../wazuh_manager/windows_agent.conf`](../wazuh_manager/windows_agent.conf) (`Security` EID `4624/4625/4634/4648/4656/4663/4672/4688/4698/4720/4732/4798/6416`, `System` EID `7045`, `Sysmon` EID `1/3/11/13/15/22`, serta `Microsoft-Windows-PowerShell/Operational` EID `4104`).
   Di sisi collector (`collector_wazuh.py`), seluruh sensor ini terintegrasi dengan pelacakan ***Parent–Child Lineage*** (`explorer.exe -> excel.exe` aman, sedangkan `excel.exe -> powershell.exe` ditandai sebagai *suspicious lineage* tanpa mengubah kontrak **18 fitur `WindowsV3FeaturesInput`**).
5. **Provisioning Awal (Jalankan 1x di PowerShell Administrator sebagai akun operator, bukan `user_01..05`):**
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
   cd C:\path\ke\ueba-wazuh-system\infra\windows_agent
   .\setup_win_agent.ps1 -UseLabDefaultPasswords -StartHealthServerNow
   # Opsional bila ingin sekaligus memasang openpyxl & python-docx untuk Opsi A:
   .\setup_win_agent.ps1 -UseLabDefaultPasswords -StartHealthServerNow -InstallOpsiADeps
   ```
6. **Cek kesiapan runtime & Opsi A sebelum menyalakan daemon:**
   ```powershell
   python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --preflight
   ```

---

## 3. Skenario A — VirtualBox *On-Demand* (Laptop Lokal)

Dirancang agar Anda tidak perlu menyalakan VM Windows 24/7 di laptop:

- **Pratinjau jadwal stokastik 14 hari & pengujian Mid-Day Aware (mis. mulai pukul `14:00`):**
  ```powershell
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --dry-run-plan --days 14 --seed 20261207
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --dry-run-plan --days 1 --start-time 14:00
  ```
- **Jalankan 1 sesi cepat untuk 1 akun (`user_01` / `user_03`), lalu selesai:**
  ```powershell
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --run-session-now --user user_01 --fast
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --run-session-now --user user_03 --fast
  ```
- **Jalankan 1 blok sesi realistis untuk semua 5 akun secara paralel lalu berhenti otomatis (VM siap dimatikan):**
  ```powershell
  # Mode cepat (demo/uji konektivitas ~20-40 detik):
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --run-batch --users all --parallel --fast

  # Mode tempo manusiawi nyata (~15-35 menit untuk semua user):
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --run-batch --users all --parallel
  ```
- **Jalankan mode `--daemon` sementara selama VM menyala siang/sore hari:**
  ```powershell
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --daemon
  ```
  *(Mid-Day Aware Planner langsung mengundi jadwal tersisa untuk hari yang sama tanpa menunggu `00:05` besok. Tekan `Ctrl+C` saat ingin mematikan VM.)*

---

## 4. Skenario B — Windows VPS 24/7

Saat nanti ditempatkan pada VPS Windows 24/7, daftarkan `--daemon` beserta listener lokal `127.0.0.1:8085` sebagai Windows Scheduled Task:

```powershell
# Pasang & langsung aktifkan Scheduled Task (AtStartup as SYSTEM: UEBAWindowsActivityDaemon & UEBAWinLocalHealthServer)
.\register_windows_task.ps1 -Install -StartNow

# Cek status kedua task
.\register_windows_task.ps1 -Status

# Cabut task bila tidak diperlukan
.\register_windows_task.ps1 -Uninstall
```

---

## 5. Checklist Verifikasi End-to-End (Windows -> Wazuh Manager -> Collector)

1. **Pastikan OpenSSH hanya listen di loopback (`127.0.0.1:22`):**
   ```powershell
   netstat -ano | findstr ":22"
   # Harus terlihat 127.0.0.1:22 LISTENING (BUKAN 0.0.0.0:22)
   ```
2. **Verifikasi Event Log Security, Sysmon (termasuk EID 15), & PowerShell 4104 lokal di VM Windows:**
   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4672,4688,6416} -MaxEvents 10
   Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1,11,13,15,22} -MaxEvents 10
   Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; ID=4104} -MaxEvents 5
   ```
3. **Verifikasi SACL (EID `4656`/`4663`) & ACL `Restricted` berjalan dengan benar (opsional, dari user standar akan gagal):**
   - Akses normal `user_01` ke `C:\UEBA-Lab\Personal\user_01` **tidak** memicu `4656`/`4663` karena SACL hanya memantau *Failure*.
   - Upaya akses tanpa izin ke `C:\UEBA-Lab\Restricted\` memicu Event ID `4656`/`4663` di `Security`.
4. **Cek *Ground Truth* sesi normal di VM Windows:**
   ```powershell
   Get-Content C:\ProgramData\UEBA-Sim\normal_sessions.jsonl -Tail 5
   ```
5. **Verifikasi masuknya log Windows di VPS Wazuh Manager (`/var/ossec/logs/archives/archives.json`) & `ueba-collector`:**
   ```bash
   sudo grep -i '"eventchannel"' /var/ossec/logs/archives/archives.json | tail -n 5
   sudo journalctl -u ueba-collector -n 30 --no-pager
   ```


---

## 6. Uji Manual Aplikasi GUI Kantor (*Baseline Learning*, 0 *False Positive*)

Untuk memastikan aktivitas desktop nyata (membuka browser Microsoft Edge, Microsoft Excel, Canva Desktop, atau editor dokumen) dipelajari sebagai perilaku wajar tanpa memicu *false positive*:

1. Masuk ke sesi desktop VM Windows (atau uji langsung dari Explorer), lalu buka **`msedge.exe`**, **`excel.exe`**, atau aplikasi desktop kantor seperti **`canva.exe`**, serta unduh 1 berkas dokumen kerja wajar (`.pdf` / `.docx`) ke `Downloads\`.
2. Pastikan rantai proses berasal dari `explorer.exe` (`explorer.exe -> msedge.exe`, `explorer.exe -> excel.exe`, `explorer.exe -> canva.exe`).
3. Setelah jendela waktu 1 jam berakhir (atau uji lokal memakai `--dry-run --include-current-hour`), periksa state collector dan dashboard:
   ```bash
   jq '.entity_profiles | with_entries(select(.key | contains("::windows::")))' collector/collector_state.json
   ```
   - `msedge.exe`, `excel.exe`, `canva.exe` tercatat dalam `known_processes`, dan `explorer.exe->excel.exe` / `explorer.exe->canva.exe` tercatat dalam `known_parent_child_pairs`.
   - `encoded_or_lolbin_count == 0` dan pemetaan MITRE menghasilkan **0 teknik serangan**.
   - Unduhan dokumen menghasilkan jejak `Sysmon EID 15 MOTW` + `HostUrl` pada `unique_targets` dan bukti forensik tanpa menaikkan risiko palsu.
