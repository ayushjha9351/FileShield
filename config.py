"""Application configuration for FileShield."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass


BASE_DIR = Path(__file__).resolve().parent
IS_VERCEL = os.getenv("VERCEL", "").strip() == "1" or bool(os.getenv("VERCEL_ENV"))


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 1, maximum: int = 10000) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def _env_extensions(name: str, default: tuple[str, ...]) -> frozenset[str]:
    raw = os.getenv(name)
    if not raw or not raw.strip():
        return frozenset(default)
    exts = {
        item.strip().lower().lstrip(".")
        for item in raw.split(",")
        if item.strip()
    }
    return frozenset(exts) if exts else frozenset(default)


def _resolve_dir(raw_path: str, fallback: Path) -> Path:
    candidate = Path(raw_path) if raw_path else fallback
    if not candidate.is_absolute():
        candidate = BASE_DIR / candidate
    return candidate.resolve()


class Config:
    """Base configuration with secure localhost-only defaults."""

    APP_NAME = "FileShield"
    APP_VERSION = "1.0.0"
    IS_VERCEL = IS_VERCEL

    # Security: SECRET_KEY should be set via environment variable in .env / Vercel env.
    # Falls back to a cryptographically strong ephemeral key per process.
    SECRET_KEY = os.getenv("FILESHIELD_SECRET_KEY") or secrets.token_hex(32)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = IS_VERCEL  # HTTPS on Vercel, HTTP on localhost

    # Localhost-only binding (never bind 0.0.0.0)
    HOST = os.getenv("FILESHIELD_HOST", "127.0.0.1").strip() or "127.0.0.1"
    PORT = _env_int("FILESHIELD_PORT", 5000, minimum=1024, maximum=65535)
    DEBUG = _env_bool("FILESHIELD_DEBUG", False)

    # Directories outside static/public web root.
    # On Vercel serverless Linux, only /tmp is writable (ephemeral across cold starts).
    _RUNTIME_ROOT = Path("/tmp/fileshield") if IS_VERCEL else BASE_DIR
    UPLOAD_FOLDER = _RUNTIME_ROOT / "uploads"
    REPORTS_FOLDER = _RUNTIME_ROOT / "reports"
    DATABASE_DIR = _RUNTIME_ROOT / "database"
    DATABASE_PATH = DATABASE_DIR / "fileshield.db"
    LOG_FILE = DATABASE_DIR / "fileshield.log"
    YARA_RULES_DIR = _resolve_dir(
        os.getenv("YARA_RULES_DIR", "scanner/rules"),
        BASE_DIR / "scanner" / "rules",
    )

    # Upload validation & policy (Vercel serverless request bodies cap at 4.5 MB)
    MAX_UPLOAD_SIZE_MB = _env_int("MAX_UPLOAD_SIZE_MB", 4 if IS_VERCEL else 25, minimum=1, maximum=500)
    MAX_CONTENT_LENGTH = MAX_UPLOAD_SIZE_MB * 1024 * 1024
    ALLOWED_EXTENSIONS = _env_extensions(
        "ALLOWED_EXTENSIONS",
        ("exe", "dll", "pdf", "docx", "zip", "js", "py", "txt"),
    )

    # Archive anti-ZIP-bomb inspection limits (files are NEVER extracted)
    MAX_ZIP_ENTRIES = _env_int("MAX_ZIP_ENTRIES", 200, minimum=1, maximum=10000)
    MAX_ZIP_UNCOMPRESSED_MB = _env_int("MAX_ZIP_UNCOMPRESSED_MB", 100, minimum=1, maximum=2048)
    MAX_ZIP_COMPRESSION_RATIO = _env_int("MAX_ZIP_COMPRESSION_RATIO", 100, minimum=2, maximum=10000)
    MAX_ARCHIVE_NESTING_DEPTH = _env_int("MAX_ARCHIVE_NESTING_DEPTH", 2, minimum=0, maximum=10)

    # Scanner engines
    CLAMAV_PATH = os.getenv("CLAMAV_PATH", "").strip()
    CLAMAV_TIMEOUT_SECONDS = _env_int("CLAMAV_TIMEOUT_SECONDS", 60, minimum=5, maximum=300)

    YARA_TIMEOUT_SECONDS = _env_int("YARA_TIMEOUT_SECONDS", 15, minimum=2, maximum=120)

    # VirusTotal hash-lookup-only integration (opt-in, never uploads files)
    VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    VIRUSTOTAL_TIMEOUT_SECONDS = _env_int("VIRUSTOTAL_TIMEOUT_SECONDS", 15, minimum=3, maximum=60)
    VIRUSTOTAL_API_BASE = "https://www.virustotal.com/api/v3"

    # Always clean up temporary uploaded files after scanning by default
    DELETE_UPLOADS_AFTER_SCAN = _env_bool("DELETE_UPLOADS_AFTER_SCAN", True)
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO"

    @classmethod
    def ensure_directories(cls) -> None:
        """Create required runtime directories outside static/."""
        for directory in (cls.UPLOAD_FOLDER, cls.REPORTS_FOLDER, cls.DATABASE_DIR):
            directory.mkdir(parents=True, exist_ok=True)
        # Enforce safe localhost binding safeguard
        if cls.HOST not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError(
                f"Refusing to bind to non-loopback host '{cls.HOST}'. "
                "FileShield is restricted to localhost only."
            )
