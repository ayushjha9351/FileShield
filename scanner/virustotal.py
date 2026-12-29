"""Optional VirusTotal SHA-256 HASH LOOKUP ONLY client.

PRIVACY & SECURITY GUARANTEES:
- NEVER uploads user files to VirusTotal.
- ONLY executes GET /api/v3/files/{sha256} when explicitly requested by the user AND
  an API key is configured in the server-side environment (`VIRUSTOTAL_API_KEY`).
- Never exposes the API key to frontend code or logs.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")

try:
    import requests  # type: ignore[import-not-found]

    REQUESTS_AVAILABLE = True
except ImportError:
    requests = None
    REQUESTS_AVAILABLE = False


@dataclass
class VirusTotalResult:
    """Normalized VirusTotal hash reputation lookup result."""

    engine: str = "VirusTotal (Hash Lookup)"
    configured: bool = False
    requested: bool = False
    status: str = "skipped"  # skipped | not_configured | not_found | found | rate_limited | error
    malicious: int = 0
    suspicious: int = 0
    undetected: int = 0
    harmless: int = 0
    total_engines: int = 0
    reputation: int | None = None
    meaningful_name: str | None = None
    permalink: str | None = None
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "configured": self.configured,
            "requested": self.requested,
            "status": self.status,
            "malicious": self.malicious,
            "suspicious": self.suspicious,
            "undetected": self.undetected,
            "harmless": self.harmless,
            "total_engines": self.total_engines,
            "reputation": self.reputation,
            "meaningful_name": self.meaningful_name,
            "permalink": self.permalink,
            "message": self.message,
            "privacy_notice": (
                "Hash lookup only — FileShield never uploads files to VirusTotal. "
                "When enabled, only the file's SHA-256 hash is transmitted to VirusTotal."
            ),
        }


def get_virustotal_status(api_key: str) -> dict[str, Any]:
    """Return non-secret VirusTotal configuration status for UI display."""
    configured = bool(api_key and api_key.strip())
    if not REQUESTS_AVAILABLE:
        return {
            "engine": "VirusTotal (Hash Lookup)",
            "configured": configured,
            "available": False,
            "status": "unavailable",
            "message": "Python package `requests` is not installed; optional hash lookup unavailable.",
        }
    if not configured:
        return {
            "engine": "VirusTotal (Hash Lookup)",
            "configured": False,
            "available": False,
            "status": "not_configured",
            "message": (
                "Optional API key not set (VIRUSTOTAL_API_KEY). "
                "FileShield operates 100% locally offline."
            ),
        }
    return {
        "engine": "VirusTotal (Hash Lookup)",
        "configured": True,
        "available": True,
        "status": "ready",
        "message": (
            "API key configured server-side. Hash-only lookups run only when "
            "explicitly checked before scanning."
        ),
    }


def lookup_hash_virustotal(
    sha256: str,
    api_key: str,
    api_base: str = "https://www.virustotal.com/api/v3",
    timeout_seconds: int = 15,
    requested: bool = False,
) -> VirusTotalResult:
    """Query VirusTotal API v3 for an existing SHA-256 report (never uploads files)."""
    configured = bool(api_key and api_key.strip())
    if not requested:
        return VirusTotalResult(
            configured=configured,
            requested=False,
            status="skipped",
            message="VirusTotal hash lookup was not requested (scan stayed 100% local).",
        )
    if not configured:
        return VirusTotalResult(
            configured=False,
            requested=True,
            status="not_configured",
            message="VirusTotal API key is not configured on the server; lookup skipped.",
        )
    if not REQUESTS_AVAILABLE:
        return VirusTotalResult(
            configured=True,
            requested=True,
            status="error",
            message="`requests` library is not installed; cannot query VirusTotal.",
        )
    if not SHA256_RE.match(sha256 or ""):
        return VirusTotalResult(
            configured=True,
            requested=True,
            status="error",
            message="Invalid SHA-256 digest format; lookup aborted.",
        )

    normalized_hash = sha256.lower()
    url = f"{api_base.rstrip('/')}/files/{normalized_hash}"
    headers = {
        "x-apikey": api_key.strip(),
        "Accept": "application/json",
    }

    try:
        response = requests.get(url, headers=headers, timeout=timeout_seconds)
    except Exception as exc:
        # Ensure API key never leaks in error messages
        logger.warning("VirusTotal lookup request failed: %s", type(exc).__name__)
        return VirusTotalResult(
            configured=True,
            requested=True,
            status="error",
            message=f"Could not contact VirusTotal ({type(exc).__name__}). Scan continued locally.",
        )

    if response.status_code == 404:
        return VirusTotalResult(
            configured=True,
            requested=True,
            status="not_found",
            permalink=f"https://www.virustotal.com/gui/file/{normalized_hash}",
            message="Hash not found in VirusTotal database. This does NOT mean the file is safe.",
        )
    if response.status_code == 429:
        return VirusTotalResult(
            configured=True,
            requested=True,
            status="rate_limited",
            message="VirusTotal API rate limit reached. Try again later.",
        )
    if response.status_code in {401, 403}:
        return VirusTotalResult(
            configured=True,
            requested=True,
            status="error",
            message="VirusTotal rejected the API key (unauthorized/forbidden). Check VIRUSTOTAL_API_KEY.",
        )
    if response.status_code >= 400:
        return VirusTotalResult(
            configured=True,
            requested=True,
            status="error",
            message=f"VirusTotal returned HTTP {response.status_code}.",
        )

    try:
        payload = response.json()
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        undetected = int(stats.get("undetected", 0))
        harmless = int(stats.get("harmless", 0))
        total = malicious + suspicious + undetected + harmless
        return VirusTotalResult(
            configured=True,
            requested=True,
            status="found",
            malicious=malicious,
            suspicious=suspicious,
            undetected=undetected,
            harmless=harmless,
            total_engines=total,
            reputation=attrs.get("reputation"),
            meaningful_name=attrs.get("meaningful_name"),
            permalink=f"https://www.virustotal.com/gui/file/{normalized_hash}",
            message=(
                f"VirusTotal reports {malicious} malicious and {suspicious} suspicious "
                f"detections out of {total} engines (hash lookup only)."
            ),
        )
    except (ValueError, KeyError, TypeError) as exc:
        logger.warning("Malformed VirusTotal JSON response: %s", exc)
        return VirusTotalResult(
            configured=True,
            requested=True,
            status="error",
            message="VirusTotal returned an unexpected response payload.",
        )
