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


class ForensicEvidence(BaseModel):
    sample_command_lines: List[str] = Field(default_factory=list)
    triggered_wazuh_rules: List[str] = Field(default_factory=list)
    credentials_redacted: Optional[bool] = None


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
    user_id: str = Field(..., min_length=2, max_length=64)
    profile_baseline: Optional[ProfileBaselineType] = None
    host: str = Field(default="WIN-SIM-VM01", min_length=1, max_length=64)
    features: Union[WindowsFeaturesInput, LinuxFeaturesInput]
    forensic_evidence: Optional[ForensicEvidence] = None
    trigger_alert: bool = Field(default=True, description="Aktifkan dispatch notifikasi Telegram bila severity CRITICAL/WARNING")

    @model_validator(mode="before")
    @classmethod
    def detect_os_and_parse_features(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        out = dict(data)
        raw_feats = out.get("features")
        explicit_os = str(out.get("os_type") or "").strip().lower()

        if explicit_os not in {"windows", "linux"}:
            if isinstance(raw_feats, LinuxFeaturesInput) or (
                isinstance(raw_feats, dict)
                and any(k in raw_feats for k in ("ssh_logon_count", "sudo_exec_count", "failed_auth_count", "shell_recon_count"))
            ):
                explicit_os = "linux"
            else:
                explicit_os = "windows"
            out["os_type"] = explicit_os

        if isinstance(raw_feats, dict):
            if explicit_os == "linux":
                out["features"] = LinuxFeaturesInput.model_validate(raw_feats)
            else:
                out["features"] = WindowsFeaturesInput.model_validate(raw_feats)

        if not out.get("agent_id"):
            out["agent_id"] = out.get("host") or ("LIN-AZURE-01" if explicit_os == "linux" else "WIN-SIM-VM01")
        if not out.get("host"):
            out["host"] = out["agent_id"]
        return out

    @model_validator(mode="after")
    def resolve_profile_default(self) -> "EvaluateRequest":
        self.user_id = self.user_id.strip().lower()
        self.agent_id = (self.agent_id or self.host).strip()
        self.host = self.host.strip()
        if self.profile_baseline is None:
            if self.os_type == "linux":
                self.profile_baseline = "Linux_Sudoer_Admin" if self.user_id in {"lin_user02", "root", "sysadmin"} else "Linux_Standard_User"
            else:
                self.profile_baseline = "Privileged_Staff" if self.user_id == "user_03" else "General_Staff"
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
    scope: Literal["simulation_only", "agent_specific", "full_seed"] = Field(default="full_seed")
    agent_id: Optional[str] = Field(default=None, max_length=64)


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
