"""
TAHAP 1 (v3.0): Kontrak Skema Pydantic Polymorphic (Windows 16 Fitur & Linux 14 Fitur),
Auto-Recalculation Rasio, Registrasi Agent, dan Scoped Reset.
"""

from typing import Any, Dict, List, Literal, Optional, Union
from pydantic import BaseModel, ConfigDict, Field, model_validator


class WindowsFeaturesInput(BaseModel):
    total_events: int = Field(..., ge=1, le=100000, description="Total event pada jendela waktu (minimal 1)")
    logon_count: int = Field(..., ge=0)
    privileged_logon_count: int = Field(..., ge=0)
    failed_count: int = Field(..., ge=0)
    off_hours_events: int = Field(..., ge=0)
    is_weekend: int = Field(..., ge=0, le=1)
    avg_hour: float = Field(..., ge=0.0, le=23.99)
    unique_targets: int = Field(..., ge=0)
    unique_processes: int = Field(..., ge=0)
    process_diversity: float = Field(default=0.0, ge=0.0)
    admin_action_count: int = Field(..., ge=0)
    doc_action_count: int = Field(..., ge=0)
    calc_count: int = Field(..., ge=0)
    creative_count: int = Field(..., ge=0)
    admin_ratio: float = Field(default=0.0, ge=0.0)
    doc_ratio: float = Field(default=0.0, ge=0.0)

    ratio_recalculated: bool = Field(default=False, exclude=True)

    @model_validator(mode="after")
    def validate_and_recalculate_ratios(self) -> "WindowsFeaturesInput":
        calc_proc_div = round(min(1.0, self.unique_processes / self.total_events), 4)
        calc_admin_ratio = round(min(1.0, self.admin_action_count / self.total_events), 4)
        calc_doc_ratio = round(min(1.0, self.doc_action_count / self.total_events), 4)

        if (
            abs(self.process_diversity - calc_proc_div) > 0.01
            or abs(self.admin_ratio - calc_admin_ratio) > 0.01
            or abs(self.doc_ratio - calc_doc_ratio) > 0.01
            or self.process_diversity > 1.0
            or self.admin_ratio > 1.0
            or self.doc_ratio > 1.0
        ):
            self.ratio_recalculated = True

        self.process_diversity = calc_proc_div
        self.admin_ratio = calc_admin_ratio
        self.doc_ratio = calc_doc_ratio
        return self


# Backward compatibility alias untuk klien v2.5
FeaturesInput = WindowsFeaturesInput


class LinuxFeaturesInput(BaseModel):
    total_events: int = Field(..., ge=1, le=100000, description="Total event Linux (auditd + auth.log) dalam 1 jam")
    ssh_logon_count: int = Field(..., ge=0)
    sudo_exec_count: int = Field(..., ge=0)
    failed_auth_count: int = Field(..., ge=0)
    off_hours_events: int = Field(..., ge=0)
    is_weekend: int = Field(..., ge=0, le=1)
    avg_hour: float = Field(..., ge=0.0, le=23.99)
    unique_commands: int = Field(..., ge=0)
    command_diversity: float = Field(default=0.0, ge=0.0)
    unique_targets: int = Field(..., ge=0)
    shell_recon_count: int = Field(..., ge=0)
    sensitive_file_access_count: int = Field(..., ge=0)
    archive_transfer_count: int = Field(..., ge=0)
    admin_cmd_ratio: float = Field(default=0.0, ge=0.0)
    unseen_source_ip_count: int = Field(default=0, ge=0, description="Login/akses dari IP sumber baru di luar baseline historis")
    persistence_or_account_mod_count: int = Field(default=0, ge=0, description="Modifikasi persistensi/akun (crontab, authorized_keys, systemd, usermod, chmod +s)")
    exec_from_temp_or_obfuscated_count: int = Field(default=0, ge=0, description="Eksekusi dari /tmp, /var/tmp, /dev/shm atau perintah obfuscated (base64|sh, curl|sh)")
    unseen_command_count: int = Field(default=0, ge=0, description="Perintah baru di luar kamus baseline historis user")

    ratio_recalculated: bool = Field(default=False, exclude=True)

    @model_validator(mode="after")
    def validate_and_recalculate_ratios(self) -> "LinuxFeaturesInput":
        calc_cmd_div = round(min(1.0, self.unique_commands / self.total_events), 4)
        min_admin_ratio = round(min(1.0, self.sudo_exec_count / self.total_events), 4)
        clamped_admin = round(min(1.0, max(self.admin_cmd_ratio, min_admin_ratio)), 4)

        if (
            abs(self.command_diversity - calc_cmd_div) > 0.01
            or self.command_diversity > 1.0
            or self.admin_cmd_ratio > 1.0
            or abs(self.admin_cmd_ratio - clamped_admin) > 0.01
        ):
            self.ratio_recalculated = True

        self.command_diversity = calc_cmd_div
        self.admin_cmd_ratio = clamped_admin
        return self


class WindowsV3FeaturesInput(BaseModel):
    """Kontrak 18 fitur simetris Windows v3.0 (Opsi W-1) sejajar dengan LinuxFeaturesInput 18F."""

    total_events: int = Field(..., ge=1, le=100000, description="Total event Windows (Security + System + Sysmon) dalam 1 jam")
    logon_count: int = Field(..., ge=0)
    privileged_logon_count: int = Field(..., ge=0)
    failed_logon_count: int = Field(..., ge=0, description="Khusus Security EventID 4625")
    off_hours_events: int = Field(..., ge=0)
    is_weekend: int = Field(..., ge=0, le=1)
    avg_hour: float = Field(..., ge=0.0, le=23.99)
    unique_processes: int = Field(..., ge=0)
    process_diversity: float = Field(default=0.0, ge=0.0)
    unique_targets: int = Field(..., ge=0)
    recon_or_admin_cmd_count: int = Field(..., ge=0)
    object_access_denied_count: int = Field(..., ge=0, description="Security EventID 4656/4663")
    archive_or_nonbrowser_net_count: int = Field(..., ge=0, description="Arsip tar/zip + Sysmon EID 3 non-browser")
    admin_cmd_ratio: float = Field(default=0.0, ge=0.0)
    remote_or_explicit_logon_count: int = Field(..., ge=0, description="RDP Type 10 / Net Type 3 / EID 4648 + unseen IP")
    persistence_or_account_mod_count: int = Field(..., ge=0, description="EID 4698 / Sysmon 13 / EID 7045 / 4720 / 4732")
    encoded_or_lolbin_count: int = Field(..., ge=0, description="-EncodedCommand, certutil, mshta, bitsadmin, eksekusi temp")
    unseen_process_count: int = Field(..., ge=0, description="Proses baru di luar profil baseline user")

    ratio_recalculated: bool = Field(default=False, exclude=True)

    @model_validator(mode="after")
    def validate_and_recalculate_ratios(self) -> "WindowsV3FeaturesInput":
        calc_proc_div = round(min(1.0, self.unique_processes / self.total_events), 4)
        calc_admin_ratio = round(min(1.0, self.recon_or_admin_cmd_count / self.total_events), 4)

        if (
            abs(self.process_diversity - calc_proc_div) > 0.01
            or self.process_diversity > 1.0
            or self.admin_cmd_ratio > 1.0
            or abs(self.admin_cmd_ratio - calc_admin_ratio) > 0.01
        ):
            self.ratio_recalculated = True

        self.process_diversity = calc_proc_div
        self.admin_cmd_ratio = calc_admin_ratio
        return self


class ForensicEvidence(BaseModel):
    sample_command_lines: List[str] = Field(default_factory=list)
    triggered_wazuh_rules: List[str] = Field(default_factory=list)
    credentials_redacted: Optional[bool] = None
    auth_context: Dict[str, Any] = Field(default_factory=dict)


ProfileBaselineType = Literal[
    "General_Staff",
    "Privileged_Staff",
    "Linux_Standard_User",
    "Linux_Sudoer_Admin",
]


class EvaluateRequest(BaseModel):
    window_start: str = Field(..., min_length=8)
    window_end: str = Field(..., min_length=8)
    agent_id: Optional[str] = Field(default=None, max_length=64)
    os_type: Literal["windows", "linux"] = Field(default="windows")
    feature_schema: Optional[Literal["v2.5_16f", "v3.0_18f"]] = None
    user_id: str = Field(..., min_length=2, max_length=64)
    profile_baseline: Optional[ProfileBaselineType] = None
    profile_source: Optional[Literal["explicit", "auto_default", "config_rule"]] = None
    host: str = Field(default="WIN-SIM-VM01", min_length=1, max_length=64)
    features: Union[WindowsFeaturesInput, WindowsV3FeaturesInput, LinuxFeaturesInput]
    forensic_evidence: Optional[ForensicEvidence] = None
    trigger_alert: bool = Field(default=True, description="Aktifkan dispatch notifikasi Telegram bila severity CRITICAL/WARNING")
    enable_llm_explainer: bool = Field(
        default=True,
        description="Set False saat Batch Replay untuk menonaktifkan panggilan API LLM eksternal secara otomatis",
    )

    @model_validator(mode="before")
    @classmethod
    def detect_os_and_parse_features(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        raw_feats = out.get("features")
        explicit_os = str(out.get("os_type") or "").strip().lower()
        explicit_schema = str(out.get("feature_schema") or "").strip()

        linux_markers = (
            "ssh_logon_count",
            "sudo_exec_count",
            "failed_auth_count",
            "shell_recon_count",
            "unseen_source_ip_count",
            "exec_from_temp_or_obfuscated_count",
            "unseen_command_count",
        )
        win_v3_markers = (
            "failed_logon_count",
            "recon_or_admin_cmd_count",
            "object_access_denied_count",
            "archive_or_nonbrowser_net_count",
            "remote_or_explicit_logon_count",
            "encoded_or_lolbin_count",
            "unseen_process_count",
        )

        if explicit_os not in {"windows", "linux"}:
            if isinstance(raw_feats, LinuxFeaturesInput) or (
                isinstance(raw_feats, dict) and any(k in raw_feats for k in linux_markers)
            ):
                explicit_os = "linux"
            else:
                explicit_os = "windows"
            out["os_type"] = explicit_os

        if explicit_os == "linux":
            out["feature_schema"] = "v3.0_18f"
            if isinstance(raw_feats, dict):
                out["features"] = LinuxFeaturesInput.model_validate(raw_feats)
        else:
            is_v3_win = (
                explicit_schema == "v3.0_18f"
                or isinstance(raw_feats, WindowsV3FeaturesInput)
                or (
                    explicit_schema != "v2.5_16f"
                    and isinstance(raw_feats, dict)
                    and any(k in raw_feats for k in win_v3_markers)
                )
            )
            if is_v3_win:
                out["feature_schema"] = "v3.0_18f"
                if isinstance(raw_feats, dict):
                    out["features"] = WindowsV3FeaturesInput.model_validate(raw_feats)
            else:
                out["feature_schema"] = "v2.5_16f"
                if isinstance(raw_feats, dict):
                    out["features"] = WindowsFeaturesInput.model_validate(raw_feats)

        if not out.get("agent_id"):
            out["agent_id"] = out.get("host") or ("LIN-AZURE-01" if explicit_os == "linux" else "WIN-SIM-VM01")
        if not out.get("host"):
            out["host"] = out["agent_id"]
        if out.get("profile_baseline") is not None and not out.get("profile_source"):
            out["profile_source"] = "explicit"
        return out

    @model_validator(mode="after")
    def resolve_profile_default(self) -> "EvaluateRequest":
        self.user_id = self.user_id.strip().lower()
        self.agent_id = (self.agent_id or self.host).strip()
        self.host = self.host.strip()
        if self.feature_schema is None:
            if self.os_type == "linux" or isinstance(self.features, WindowsV3FeaturesInput):
                self.feature_schema = "v3.0_18f"
            else:
                self.feature_schema = "v2.5_16f"
        if self.profile_baseline is None:
            from backend.rules_registry import rules_registry

            resolved_prof, resolved_src = rules_registry.resolve_default_profile(
                self.os_type,
                self.user_id,
                agent_id=self.agent_id,
            )
            self.profile_baseline = resolved_prof  # type: ignore[assignment]
            if self.profile_source is None:
                self.profile_source = resolved_src  # type: ignore[assignment]
        elif self.profile_source is None:
            self.profile_source = "explicit"
        return self


class AgentRegisterRequest(BaseModel):
    agent_id: str = Field(..., min_length=2, max_length=64)
    agent_name: Optional[str] = Field(default=None, max_length=64)
    os_type: Literal["windows", "linux"] = Field(default="linux")
    ip_address: str = Field(default="100.64.0.10", max_length=64)
    group_name: Optional[str] = Field(default=None, max_length=64)
    timezone: str = Field(default="Asia/Makassar", max_length=64)
    wazuh_status: Literal["active", "disconnected", "pending", "never_connected"] = Field(default="pending")
    baseline_status: Optional[Literal["NEW", "PROFILING", "MATURE"]] = None


class SystemResetRequest(BaseModel):
    scope: Literal["simulation_only", "agent_specific", "full_seed"] = Field(default="agent_specific")
    agent_id: Optional[str] = Field(default=None, max_length=64)
    confirmation_phrase: str = Field(..., min_length=4, max_length=128)
    admin_password: str = Field(..., min_length=1, max_length=128)
    reset_collector_cursor: bool = Field(default=True)


class DeployTokenRequest(BaseModel):
    agent_name: str = Field(..., min_length=2, max_length=64, description="Nama unik agent baru (misal LIN-NEW-02)")
    os_type: Literal["linux", "windows"] = Field(default="linux")
    network_mode: Literal["tailscale", "public"] = Field(
        default="tailscale",
        description="Jalur koneksi agent ke Wazuh Manager: 'tailscale' (internal/Azure) atau 'public' (eksternal/uji dosen)",
    )
    manager_ip: Optional[str] = Field(default=None, max_length=128)
    group_name: Optional[str] = Field(default=None, max_length=64)
    timezone: str = Field(default="Asia/Makassar", max_length=64)
    ttl_minutes: int = Field(default=15, ge=1, le=60)
    public_api_base: Optional[str] = Field(default=None, max_length=256)


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)
    portal: Literal["soc", "deploy"] = Field(default="soc")


class TelegramTestRequest(BaseModel):
    message: str = Field(
        default="[UEBA Sentinel] Uji konektivitas webhook Telegram Bot SOC berhasil.",
        min_length=3,
        max_length=1000,
    )


class MitreTechnique(BaseModel):
    technique_id: str
    name: str
    tactic: str
    matched_indicator: str


TriageStatusType = Literal[
    "AUTO_CLEARED",
    "UNREVIEWED",
    "OPEN",
    "INVESTIGATING",
    "CONFIRMED_TRUE",
    "CONFIRMED_COMPROMISE",
    "FALSE_POSITIVE",
    "BENIGN_ANOMALY",
]


class TriageUpdateRequest(BaseModel):
    triage_status: TriageStatusType
    analyst_notes: str = Field(default="", max_length=500)
    reviewed_by: str = Field(default="SOC_Analyst_Web", max_length=64)


class ExplainabilityItem(BaseModel):
    feature: str
    category: str
    impact_tier: Optional[str] = None
    observed_value: float
    profile_median: float
    robust_z_score: float
    reason: str


class EvaluateResponse(BaseModel):
    status: str
    evaluation_id: str
    latency_ms: float
    ratio_recalculated: bool
    entity: Dict[str, Any]
    validated_features: Dict[str, Any]
    model_predictions: Dict[str, Any]
    explainability_mad: List[ExplainabilityItem]
    mitre_techniques: List[MitreTechnique] = Field(default_factory=list)
    context_flags: Dict[str, Any] = Field(default_factory=dict)
    baseline_lifecycle: Dict[str, Any] = Field(default_factory=dict)
    recommended_playbook: Optional[Dict[str, Any]] = None
    forensic_evidence: ForensicEvidence
    integrations: Dict[str, Any]


# ==============================================================================
# TAHAP 6.3: Skema Pengaturan Sistem, Service API Key & Day-2 Observability
# ==============================================================================


class OperationalPoliciesUpdateRequest(BaseModel):
    benign_guard_max_score: Optional[float] = Field(default=None, ge=10.0, le=95.0)
    high_impact_z_threshold: Optional[float] = Field(default=None, ge=1.0, le=10.0)
    low_volume_event_threshold: Optional[int] = Field(default=None, ge=1, le=500)
    business_hours_range: Optional[List[float]] = Field(default=None, min_length=2, max_length=2)
    failed_count_brute_force_threshold: Optional[int] = Field(default=None, ge=1, le=100)
    max_command_line_length: Optional[int] = Field(default=None, ge=50, le=10000)


class ConnectivitySettingsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    WAZUH_API_URL: Optional[str] = Field(default=None, max_length=256)
    WAZUH_API_USER: Optional[str] = Field(default=None, max_length=64)
    WAZUH_VERIFY_SSL: Optional[bool] = Field(default=None)
    WAZUH_MANAGER_TAILSCALE_IP: Optional[str] = Field(default=None, max_length=128)
    WAZUH_MANAGER_PUBLIC_HOST: Optional[str] = Field(default=None, max_length=128)
    TELEGRAM_CHAT_ID: Optional[str] = Field(default=None, max_length=64)
    PUBLIC_API_BASE_URL: Optional[str] = Field(default=None, max_length=256)
    ENABLE_LLM_EXPLAINER: Optional[bool] = Field(default=None)
    LLM_BASE_URL: Optional[str] = Field(default=None, max_length=256)
    LLM_MODEL: Optional[str] = Field(default=None, max_length=80)


class UiPreferencesUpdateRequest(BaseModel):
    auto_refresh_ms: Optional[int] = Field(default=None, ge=5000, le=300000)
    live_sync_interval_ms: Optional[int] = Field(default=None, ge=10000, le=300000)
    show_seed_events: Optional[bool] = Field(default=None)


class RotateEnvSecretsRequest(BaseModel):
    updates: Dict[str, str] = Field(..., min_length=1)


class ServiceApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=80)
    scope: Literal["host_metrics_only", "collector_ingest"] = Field(default="host_metrics_only")


class HostMetricsPayload(BaseModel):
    host_name: str = Field(..., min_length=1, max_length=80)
    host_role: Literal["wazuh_manager", "ueba_backend", "monitored_vm", "endpoint"] = Field(default="monitored_vm")
    agent_id: Optional[str] = Field(default=None, max_length=80)
    os_family: str = Field(default="linux", max_length=32)
    cpu_percent: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    cpu_cores: Optional[int] = Field(default=None, ge=1, le=512)
    ram_used_mb: Optional[float] = Field(default=None, ge=0.0)
    ram_total_mb: Optional[float] = Field(default=None, ge=0.0)
    ram_percent: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    swap_used_mb: Optional[float] = Field(default=None, ge=0.0)
    swap_total_mb: Optional[float] = Field(default=None, ge=0.0)
    swap_percent: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    disk_used_gb: Optional[float] = Field(default=None, ge=0.0)
    disk_total_gb: Optional[float] = Field(default=None, ge=0.0)
    disk_percent: Optional[float] = Field(default=None, ge=0.0, le=100.0)
    archives_size_mb: Optional[float] = Field(default=None, ge=0.0)
    alerts_size_mb: Optional[float] = Field(default=None, ge=0.0)
    db_size_mb: Optional[float] = Field(default=None, ge=0.0)
    uptime_sec: Optional[int] = Field(default=None, ge=0)
    load_avg_1m: Optional[float] = Field(default=None, ge=0.0)
    extra: Dict[str, Any] = Field(default_factory=dict)


class AgentDeleteRequest(BaseModel):
    confirm_agent_id: str = Field(..., min_length=1, max_length=80)
    force_active: bool = Field(default=False)
    purge_history: bool = Field(default=False)
    remove_from_wazuh: bool = Field(default=True)


class AgentUserDeleteRequest(BaseModel):
    confirm_user_id: str = Field(..., min_length=1, max_length=64)
    purge_history: bool = Field(default=False)


class RawBackupTicketRequest(BaseModel):
    rel_path: str = Field(..., min_length=1, max_length=256)


class ColabPullTokenRequest(BaseModel):
    os_type: Literal["linux", "windows_v3", "windows"] = Field(default="linux")
    agent_id: Optional[str] = Field(default=None, max_length=64)
    only_clean: bool = Field(default=False)
    include_quarantined: bool = Field(default=True)
    include_seed: bool = Field(default=False)
    include_unauthenticated: bool = Field(default=False)
    include_raw_cli: bool = Field(default=False)
    start_date: Optional[str] = Field(default=None, max_length=64)
    end_date: Optional[str] = Field(default=None, max_length=64)
    format: Literal["csv", "zip"] = Field(default="zip")
    ttl_minutes: int = Field(default=10, ge=1, le=30)
