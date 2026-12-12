"""
SELF-HOSTED JWT (HS256) + RBAC AUTHENTICATION SERVICE (Rp 0 · Tanpa Kartu Kredit)
- Password hashing aman menggunakan PBKDF2-HMAC-SHA256 (200.000 iterasi + 16-byte salt acak).
- Signed JWT RFC 7519 HS256 (pure Python stdlib, bebas dependensi eksternal) dengan TTL 8 jam.
- Role-Based Access Control (RBAC 3 Peran - Least Privilege):
    * 'super_admin'     : akses penuh SOC + Pengaturan Sistem + Manajemen API Key + Reset/Hapus + Deploy Portal.
    * 'soc_analyst'     : akses operasional SOC (Dashboard, Fleet, Event, Triage, Playbook, Simulator, Benchmark, Monitor Resource) + Deploy Portal; ditolak (403) pada Settings, API Key, Reset DB & Hapus Agent.
    * 'deploy_operator' : khusus Deploy Portal (OTT); ditolak (403) pada endpoint SOC.
- Dilengkapi JTI revocation set saat logout dan sliding-window brute-force rate limiter (5 gagal/menit).
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from dotenv import load_dotenv

SYSTEM_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LAB_JWT_SECRET = "ueba-jwt-lab-secret-2026-change-in-public"
DEFAULT_LAB_SOC_PASS = "SocAdmin#2026!"
DEFAULT_LAB_ANALYST_PASS = "AnalystSoc#2026!"
DEFAULT_LAB_DEPLOY_PASS = "DeployOps#2026!"

VALID_ROLES = frozenset({"super_admin", "soc_analyst", "deploy_operator"})
SOC_ACCESS_ROLES = frozenset({"super_admin", "soc_analyst"})
SUPER_ADMIN_ROLES = frozenset({"super_admin"})
DEPLOY_PORTAL_ROLES = frozenset({"deploy_operator", "soc_analyst", "super_admin"})

PBKDF2_ITERATIONS = 200_000
JWT_TTL_SECONDS = 8 * 3600  # 8 jam
RATE_LIMIT_MAX_ATTEMPTS = 5
RATE_LIMIT_WINDOW_SECONDS = 60


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def hash_password(plain_password: str, salt_hex: Optional[str] = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    try:
        scheme, iter_str, salt_hex, expected_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iter_str)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            plain_password.encode("utf-8"),
            bytes.fromhex(salt_hex),
            iters,
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


def get_jwt_secret() -> str:
    load_dotenv(SYSTEM_ROOT / ".env", override=False)
    app_env = os.getenv("APP_ENV", "lab").strip().lower()
    val = os.getenv("UEBA_JWT_SECRET", "").strip()
    if not val or val.startswith("YOUR_"):
        if app_env == "public":
            raise RuntimeError("UEBA_JWT_SECRET kuat wajib diatur pada mode APP_ENV=public.")
        return DEFAULT_LAB_JWT_SECRET
    if app_env == "public" and val == DEFAULT_LAB_JWT_SECRET:
        raise RuntimeError("DEFAULT_LAB_JWT_SECRET dilarang digunakan pada mode APP_ENV=public.")
    return val


def is_read_auth_required() -> bool:
    """
    Menentukan apakah endpoint GET sensitif wajib menyertakan JWT / X-API-Key.
    - Pada APP_ENV=public: default True (wajib login untuk semua pembacaan data forensik).
    - Pada APP_ENV=lab   : default False kecuali REQUIRE_AUTH_ON_READ=true di .env.
    """
    load_dotenv(SYSTEM_ROOT / ".env", override=False)
    explicit = os.getenv("REQUIRE_AUTH_ON_READ", "").strip().lower()
    if explicit in {"1", "true", "yes"}:
        return True
    if explicit in {"0", "false", "no"}:
        return False
    return os.getenv("APP_ENV", "lab").strip().lower() == "public"


def get_default_seed_accounts() -> List[Dict[str, str]]:
    """Akun bawaan 3 peran RBAC yang di-seed ke tabel auth_users (sandi diambil dari .env bila diset)."""
    load_dotenv(SYSTEM_ROOT / ".env", override=False)
    admin_user = os.getenv("UEBA_SOC_ADMIN_USER", "admin_soc").strip().lower() or "admin_soc"
    admin_pass = os.getenv("UEBA_SOC_ADMIN_PASS", "").strip()
    if not admin_pass or admin_pass.startswith("YOUR_"):
        admin_pass = DEFAULT_LAB_SOC_PASS

    analyst_user = os.getenv("UEBA_ANALYST_USER", "analyst_soc").strip().lower() or "analyst_soc"
    analyst_pass = os.getenv("UEBA_ANALYST_PASS", "").strip()
    if not analyst_pass or analyst_pass.startswith("YOUR_"):
        analyst_pass = DEFAULT_LAB_ANALYST_PASS

    dep_user = os.getenv("UEBA_DEPLOY_USER", "deployer").strip().lower() or "deployer"
    dep_pass = os.getenv("UEBA_DEPLOY_USER_PASS", "").strip()
    if not dep_pass or dep_pass.startswith("YOUR_"):
        dep_pass = DEFAULT_LAB_DEPLOY_PASS

    return [
        {
            "username": admin_user,
            "password": admin_pass,
            "role": "super_admin",
            "display_name": "Super Admin SOC",
        },
        {
            "username": analyst_user,
            "password": analyst_pass,
            "role": "soc_analyst",
            "display_name": "SOC Analyst",
        },
        {
            "username": dep_user,
            "password": dep_pass,
            "role": "deploy_operator",
            "display_name": "Endpoint Onboarding Operator",
        },
    ]


class JWTAuthManager:
    """Manajer penerbitan, verifikasi, pencabutan (logout JTI), & rate-limiter login."""

    def __init__(self):
        self._lock = threading.RLock()
        self._revoked_jtis: Dict[str, float] = {}
        self._failed_attempts: Dict[str, List[float]] = {}

    def _cleanup(self) -> None:
        now = time.time()
        expired_jtis = [j for j, exp in self._revoked_jtis.items() if now > exp]
        for j in expired_jtis:
            self._revoked_jtis.pop(j, None)

    def check_rate_limit(self, bucket_key: str) -> Tuple[bool, int]:
        now = time.time()
        with self._lock:
            attempts = [ts for ts in self._failed_attempts.get(bucket_key, []) if now - ts < RATE_LIMIT_WINDOW_SECONDS]
            self._failed_attempts[bucket_key] = attempts
            if len(attempts) >= RATE_LIMIT_MAX_ATTEMPTS:
                retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - attempts[0])))
                return False, retry_after
            return True, 0

    def record_login_failure(self, bucket_key: str) -> None:
        now = time.time()
        with self._lock:
            attempts = [ts for ts in self._failed_attempts.get(bucket_key, []) if now - ts < RATE_LIMIT_WINDOW_SECONDS]
            attempts.append(now)
            self._failed_attempts[bucket_key] = attempts

    def clear_login_failures(self, bucket_key: str) -> None:
        with self._lock:
            self._failed_attempts.pop(bucket_key, None)

    def create_access_token(
        self,
        username: str,
        role: str,
        display_name: str,
        ttl_seconds: int = JWT_TTL_SECONDS,
    ) -> Dict[str, Any]:
        secret = get_jwt_secret().encode("utf-8")
        now = int(time.time())
        exp = now + int(ttl_seconds)
        jti = secrets.token_hex(16)

        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "sub": username,
            "role": role,
            "name": display_name,
            "jti": jti,
            "iat": now,
            "exp": exp,
        }
        h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(secret, signing_input, hashlib.sha256).digest()
        token = f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"

        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in_seconds": int(ttl_seconds),
            "expires_at_utc": datetime.fromtimestamp(exp, tz=timezone.utc).isoformat(),
            "user": {
                "username": username,
                "role": role,
                "display_name": display_name,
            },
        }

    def verify_access_token(self, token: str) -> Dict[str, Any]:
        if not token or token.count(".") != 2:
            raise ValueError("Format token JWT tidak valid.")

        h_b64, p_b64, s_b64 = token.strip().split(".", 2)
        secret = get_jwt_secret().encode("utf-8")
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = _b64url_encode(hmac.new(secret, signing_input, hashlib.sha256).digest())
        if not hmac.compare_digest(s_b64, expected_sig):
            raise ValueError("Tanda tangan JWT tidak sah.")

        payload = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        now = int(time.time())
        if int(payload.get("exp", 0)) < now:
            raise ValueError("Sesi login JWT telah kedaluwarsa. Silakan login kembali.")

        jti = str(payload.get("jti", ""))
        with self._lock:
            self._cleanup()
            if jti and jti in self._revoked_jtis:
                raise ValueError("Sesi login telah dicabut (logout). Silakan login kembali.")

        return payload

    def revoke_token(self, token: str) -> bool:
        try:
            payload = self.verify_access_token(token)
        except Exception:
            return False
        jti = str(payload.get("jti", ""))
        exp = float(payload.get("exp", time.time() + JWT_TTL_SECONDS))
        if jti:
            with self._lock:
                self._revoked_jtis[jti] = exp
            return True
        return False


jwt_manager = JWTAuthManager()
