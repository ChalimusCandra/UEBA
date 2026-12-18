"""
API Security Hardening — Dual-Mode Self-Hosted JWT + RBAC & Role-Scoped Machine Keys.
- Browser Web Apps: memakai Authorization: Bearer <JWT> (role 'soc_analyst' / 'deploy_operator').
- Klien Mesin (Collector / Postman / Telegram): tetap kompatibel dengan X-API-Key & X-Deploy-Key.
- Pada mode publik (APP_ENV=public), seluruh fallback kunci default lab dinonaktifkan dan
  pembacaan data sensitif (GET) otomatis wajib autentikasi (REQUIRE_AUTH_ON_READ=true).
"""

import hmac
import os
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from dotenv import load_dotenv
from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

from backend.auth_service import (
    DEPLOY_PORTAL_ROLES,
    SOC_ACCESS_ROLES,
    SUPER_ADMIN_ROLES,
    is_read_auth_required,
    jwt_manager,
)
from backend.database import verify_service_api_key

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LAB_API_KEY = "ueba-soc-2026-secret"
DEFAULT_LAB_DEPLOY_KEY = "ueba-deploy-2026-secret"

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)
deploy_key_header = APIKeyHeader(name="X-Deploy-Key", auto_error=False)
bearer_scheme = HTTPBearer(auto_error=False)


def get_app_env() -> str:
    load_dotenv(SYSTEM_ROOT / ".env", override=False)
    return os.getenv("APP_ENV", "lab").strip().lower()


def is_system_reset_allowed() -> bool:
    """
    Mengontrol apakah operasi reset/purge database diizinkan via API:
    - Jika ALLOW_SYSTEM_RESET diset eksplisit ('true'/'false'), nilai tersebut diprioritaskan.
    - Default pada mode 'lab': True.
    - Pada mode 'public': diizinkan bila ALLOW_PUBLIC_SETTINGS_EDIT=true (tetap wajib lolos verifikasi tambahan 2 lapis).
    """
    load_dotenv(SYSTEM_ROOT / ".env", override=False)
    raw = os.getenv("ALLOW_SYSTEM_RESET", "").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    if get_app_env() != "public":
        return True
    return os.getenv("ALLOW_PUBLIC_SETTINGS_EDIT", "").strip().lower() in {"1", "true", "yes", "on"}


def get_expected_api_key() -> str:
    """Membaca UEBA_API_KEY (hak akses SOC); menonaktifkan fallback default saat APP_ENV=public."""
    load_dotenv(SYSTEM_ROOT / ".env", override=False)
    val = os.getenv("UEBA_API_KEY", "").strip()
    is_public = get_app_env() == "public"

    if not val or val.startswith("YOUR_"):
        if is_public:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Server misconfigured: UEBA_API_KEY kuat wajib diatur pada mode APP_ENV=public.",
            )
        return DEFAULT_LAB_API_KEY

    if is_public and val == DEFAULT_LAB_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server misconfigured: DEFAULT_LAB_API_KEY dilarang pada mode APP_ENV=public.",
        )
    return val


def get_expected_deploy_key() -> str:
    """Membaca UEBA_DEPLOY_KEY (hak akses khusus Portal Deployment terpisah)."""
    load_dotenv(SYSTEM_ROOT / ".env", override=False)
    val = os.getenv("UEBA_DEPLOY_KEY", "").strip()
    is_public = get_app_env() == "public"

    if not val or val.startswith("YOUR_"):
        if is_public:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Server misconfigured: UEBA_DEPLOY_KEY kuat wajib diatur pada mode APP_ENV=public.",
            )
        return DEFAULT_LAB_DEPLOY_KEY

    if is_public and val in {DEFAULT_LAB_DEPLOY_KEY, DEFAULT_LAB_API_KEY}:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server misconfigured: DEFAULT_LAB_DEPLOY_KEY dilarang pada mode APP_ENV=public.",
        )
    return val


def _extract_jwt_payload(bearer: Optional[HTTPAuthorizationCredentials]) -> Optional[Dict[str, Any]]:
    if not isinstance(bearer, HTTPAuthorizationCredentials) or not bearer.credentials:
        return None
    try:
        return jwt_manager.verify_access_token(bearer.credentials)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Unauthorized: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


def verify_jwt_session(bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme)) -> Dict[str, Any]:
    """Memvalidasi sesi Bearer JWT aktif (untuk /auth/me dan /auth/logout)."""
    payload = _extract_jwt_payload(bearer)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Token Bearer JWT dibutuhkan.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload


def verify_api_key(
    api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> str:
    """
    Guard operasi tulis/mutasi SOC (triage, simulator, registrasi, telegram test):
    - Menerima Bearer JWT dengan role 'super_admin' atau 'soc_analyst' (menolak 'deploy_operator' dengan 403 Forbidden), ATAU
    - Menerima header X-API-Key yang cocok dengan UEBA_API_KEY.
    """
    jwt_payload = _extract_jwt_payload(bearer)
    if jwt_payload is not None:
        if jwt_payload.get("role") not in SOC_ACCESS_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Peran akun tidak memiliki izin operasi SOC.",
            )
        return f"jwt:{jwt_payload.get('sub')}"

    clean_key = api_key.strip() if isinstance(api_key, str) else ""
    if clean_key.startswith("ueba_svc_"):
        svc = verify_service_api_key(clean_key)
        if svc is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Service API Key scope '{svc['scope']}' tidak memiliki hak akses administrasi/triage SOC.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Service API Key tidak valid atau sudah dicabut.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    expected = get_expected_api_key()
    if not clean_key or not hmac.compare_digest(clean_key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Login SOC (Bearer JWT) atau header X-API-Key sah diperlukan.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return clean_key


def verify_super_admin(
    api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> str:
    """
    Guard operasi administratif sensitif (Settings, Rules Reload, API Keys, Reset DB, Hapus Agent):
    - Menerima HANYA Bearer JWT dengan role 'super_admin' (menolak 'soc_analyst' & 'deploy_operator' dengan 403), ATAU
    - Menerima master header X-API-Key yang cocok dengan UEBA_API_KEY (menolak Service Key ueba_svc_* dengan 403).
    """
    jwt_payload = _extract_jwt_payload(bearer)
    if jwt_payload is not None:
        if jwt_payload.get("role") not in SUPER_ADMIN_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Operasi ini terkunci khusus untuk peran super_admin.",
            )
        return f"jwt:{jwt_payload.get('sub')}"

    clean_key = api_key.strip() if isinstance(api_key, str) else ""
    if clean_key.startswith("ueba_svc_"):
        svc = verify_service_api_key(clean_key)
        if svc is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Service API Key scope '{svc['scope']}' tidak memiliki hak akses super_admin.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Service API Key tidak valid atau telah dicabut.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    expected = get_expected_api_key()
    if not clean_key or not hmac.compare_digest(clean_key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Login super_admin (Bearer JWT) atau master X-API-Key sah diperlukan.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return clean_key


def get_current_soc_actor(
    api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> Dict[str, Any]:
    """
    Dependency auth server-side untuk operasi Triage & Approve-and-Learn:
    - Mengekstrak username & role langsung dari Bearer JWT ('super_admin' / 'soc_analyst').
    - Menolak 'deploy_operator' dan Service Key 'ueba_svc_*' dengan 403 Forbidden.
    - Menerima master X-API-Key (untuk jalur internal Bot Telegram / otomasi terotorisasi).
    """
    jwt_payload = _extract_jwt_payload(bearer)
    if jwt_payload is not None:
        role = str(jwt_payload.get("role") or "").strip()
        if role not in SOC_ACCESS_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Peran akun tidak memiliki izin operasi SOC / Approve & Learn.",
            )
        sub = str(jwt_payload.get("sub") or "").strip().lower()
        return {"actor": sub or "soc_user", "role": role, "auth_type": "jwt"}

    clean_key = api_key.strip() if isinstance(api_key, str) else ""
    if clean_key.startswith("ueba_svc_"):
        svc = verify_service_api_key(clean_key)
        if svc is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Service API Key scope '{svc['scope']}' tidak memiliki hak akses triage/policy SOC.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Service API Key tidak valid atau sudah dicabut.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    expected = get_expected_api_key()
    if clean_key and hmac.compare_digest(clean_key, expected):
        return {"actor": "master_api_key", "role": "super_admin", "auth_type": "master_key"}

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized: Login SOC (Bearer JWT) atau header X-API-Key sah diperlukan.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def verify_soc_read(
    api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> Optional[str]:
    """
    Guard pembacaan data forensik SOC (GET):
    - Jika REQUIRE_AUTH_ON_READ=true (atau APP_ENV=public), wajib menyertakan Bearer JWT ('super_admin'/'soc_analyst') atau X-API-Key.
    - Jika mode lab dengan REQUIRE_AUTH_ON_READ=false, tetap menolak JWT ber-role 'deploy_operator' (403).
    """
    jwt_payload = _extract_jwt_payload(bearer)
    if jwt_payload is not None:
        if jwt_payload.get("role") not in SOC_ACCESS_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Peran deploy_operator tidak diizinkan membaca data forensik SOC.",
            )
        return f"jwt:{jwt_payload.get('sub')}"

    if not is_read_auth_required():
        return None

    clean_key = api_key.strip() if isinstance(api_key, str) else ""
    if clean_key.startswith("ueba_svc_"):
        svc = verify_service_api_key(clean_key)
        if svc is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Service API Key scope '{svc['scope']}' tidak memiliki izin membaca data forensik SOC.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Service API Key tidak valid atau telah dicabut.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    expected = get_expected_api_key()
    if clean_key and hmac.compare_digest(clean_key, expected):
        return "master_api_key"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized: Silakan login ke SOC Dashboard untuk mengakses data forensik.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def verify_deploy_key(
    deploy_key: Optional[str] = Security(deploy_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> str:
    """
    Guard khusus Portal Deployment (OTT & Bootstrap Generator):
    - Menerima Bearer JWT dengan role 'deploy_operator' atau 'soc_analyst', ATAU
    - Menerima header X-Deploy-Key yang cocok dengan UEBA_DEPLOY_KEY.
    """
    jwt_payload = _extract_jwt_payload(bearer)
    if jwt_payload is not None:
        if jwt_payload.get("role") not in DEPLOY_PORTAL_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: Peran akun tidak diizinkan mengakses Portal Deployment.",
            )
        return f"jwt:{jwt_payload.get('sub')}"

    expected = get_expected_deploy_key()
    clean_key = deploy_key.strip() if isinstance(deploy_key, str) else ""
    if not clean_key or not hmac.compare_digest(clean_key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: Login Portal Deployment (Bearer JWT) atau header X-Deploy-Key diperlukan.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return clean_key


def _authorize_master_or_service(
    api_key: Optional[str],
    bearer: Optional[HTTPAuthorizationCredentials],
    allowed_scopes: Tuple[str, ...],
    endpoint_label: str,
) -> str:
    jwt_payload = _extract_jwt_payload(bearer)
    if jwt_payload is not None:
        if jwt_payload.get("role") not in SOC_ACCESS_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Peran akun tidak diizinkan mengakses {endpoint_label}.",
            )
        return f"jwt:{jwt_payload.get('sub')}"

    clean_key = api_key.strip() if isinstance(api_key, str) else ""
    if clean_key.startswith("ueba_svc_"):
        svc = verify_service_api_key(clean_key)
        if svc is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized: Service API Key tidak valid atau telah dicabut.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if svc["scope"] not in allowed_scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: Service API Key scope '{svc['scope']}' tidak memiliki izin untuk {endpoint_label}.",
            )
        return f"svc:{svc['name']}:{svc['scope']}"

    expected = get_expected_api_key()
    if clean_key and hmac.compare_digest(clean_key, expected):
        return "master_api_key"

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=f"Unauthorized: JWT soc_analyst, UEBA_API_KEY, atau Service Key sah diperlukan untuk {endpoint_label}.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def verify_telemetry_ingest(
    api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> str:
    """Guard /api/v1/detect/evaluate: menerima JWT soc_analyst, master UEBA_API_KEY, atau service key collector_ingest."""
    return _authorize_master_or_service(
        api_key=api_key,
        bearer=bearer,
        allowed_scopes=("collector_ingest",),
        endpoint_label="POST /api/v1/detect/evaluate",
    )


def verify_metrics_ingest(
    api_key: Optional[str] = Security(api_key_header),
    bearer: Optional[HTTPAuthorizationCredentials] = Security(bearer_scheme),
) -> str:
    """Guard /api/v1/system/host-metrics: menerima JWT soc_analyst, master UEBA_API_KEY, atau service key host_metrics_only / collector_ingest."""
    return _authorize_master_or_service(
        api_key=api_key,
        bearer=bearer,
        allowed_scopes=("host_metrics_only", "collector_ingest"),
        endpoint_label="POST /api/v1/system/host-metrics",
    )
