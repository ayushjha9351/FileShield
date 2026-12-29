"""Local ClamAV command-line scanner (`clamscan`) integration.

Security notes:
- Always invokes `clamscan` with an argument list (`shell=False`) and explicit timeout.
- Never executes scanned files.
- Reports missing scanner, database errors, and timeouts gracefully.
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

COMMON_WINDOWS_CLAMSCAN_PATHS = (
    Path(r"C:\Program Files\ClamAV\clamscan.exe"),
    Path(r"C:\Program Files (x86)\ClamAV\clamscan.exe"),
    Path(r"C:\ClamAV\clamscan.exe"),
)

SIGNATURE_LINE_RE = re.compile(r"^.*:\s*(.+?)\s+FOUND\s*$")


@dataclass
class ClamAVResult:
    """Normalized result returned by the ClamAV CLI engine."""

    engine: str = "ClamAV"
    available: bool = False
    status: str = "unavailable"  # clean | infected | error | timeout | unavailable
    executable_path: str | None = None
    version: str | None = None
    signatures: list[str] = field(default_factory=list)
    message: str = ""
    raw_output: str = ""

    def to_dict(self) -> dict:
        return {
            "engine": self.engine,
            "available": self.available,
            "status": self.status,
            "executable_path": self.executable_path,
            "version": self.version,
            "signatures": self.signatures,
            "message": self.message,
            "raw_output": self.raw_output[:1000],
        }


def resolve_clamscan_path(configured_path: str = "") -> Path | None:
    """Locate clamscan executable from config, PATH, or common Windows directories."""
    if configured_path:
        candidate = Path(configured_path)
        if candidate.is_file():
            return candidate.resolve()
        found = shutil.which(configured_path)
        if found:
            return Path(found).resolve()
        return None

    for name in ("clamscan", "clamscan.exe"):
        found = shutil.which(name)
        if found:
            return Path(found).resolve()

    if os.name == "nt":
        for candidate in COMMON_WINDOWS_CLAMSCAN_PATHS:
            if candidate.is_file():
                return candidate.resolve()

    return None


def get_clamav_status(configured_path: str = "", timeout_seconds: int = 10) -> dict:
    """Inspect local ClamAV installation availability and version safely."""
    exe = resolve_clamscan_path(configured_path)
    if not exe:
        return {
            "engine": "ClamAV",
            "available": False,
            "status": "unavailable",
            "executable_path": None,
            "version": None,
            "message": (
                "ClamAV CLI (`clamscan`) was not found. Install ClamAV for Windows "
                "and add it to PATH or set CLAMAV_PATH in .env."
            ),
        }

    version_str = None
    try:
        proc = subprocess.run(
            [str(exe), "--version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        if proc.returncode == 0:
            version_str = (proc.stdout or proc.stderr).strip().splitlines()[0][:120]
    except (subprocess.TimeoutExpired, OSError) as exc:
        logger.warning("Failed to query ClamAV version: %s", exc)

    return {
        "engine": "ClamAV",
        "available": True,
        "status": "ready",
        "executable_path": str(exe),
        "version": version_str or "Unknown version",
        "message": "Local ClamAV CLI scanner is available.",
    }


def scan_with_clamav(
    file_path: Path,
    configured_path: str = "",
    timeout_seconds: int = 60,
) -> ClamAVResult:
    """Run `clamscan --no-summary` against a single isolated file path."""
    exe = resolve_clamscan_path(configured_path)
    if not exe:
        return ClamAVResult(
            available=False,
            status="unavailable",
            message=(
                "ClamAV is not installed or not configured. "
                "Signature scanning via ClamAV was skipped."
            ),
        )

    target = Path(file_path).resolve()
    if not target.is_file():
        return ClamAVResult(
            available=True,
            status="error",
            executable_path=str(exe),
            message="Target file is missing or unreadable prior to ClamAV scan.",
        )

    # Strict argument list (no shell interpolation)
    cmd = [
        str(exe),
        "--no-summary",
        "--infected",
        str(target),
    ]

    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("ClamAV scan timed out after %ds", timeout_seconds)
        return ClamAVResult(
            available=True,
            status="timeout",
            executable_path=str(exe),
            message=f"ClamAV scan timed out after {timeout_seconds} seconds.",
        )
    except OSError as exc:
        logger.exception("ClamAV execution failed: %s", exc)
        return ClamAVResult(
            available=True,
            status="error",
            executable_path=str(exe),
            message=f"Failed to execute ClamAV: {exc}",
        )

    combined_output = "\n".join(part for part in (proc.stdout, proc.stderr) if part).strip()

    # ClamAV exit codes: 0 = no virus found, 1 = virus(es) found, 2 = error(s) occurred
    if proc.returncode == 0:
        return ClamAVResult(
            available=True,
            status="clean",
            executable_path=str(exe),
            signatures=[],
            message="No known malware signatures matched by ClamAV.",
            raw_output=combined_output,
        )

    if proc.returncode == 1:
        signatures: list[str] = []
        for line in (proc.stdout or "").splitlines():
            match = SIGNATURE_LINE_RE.search(line.strip())
            if match:
                sig = match.group(1).strip()
                if sig and sig not in signatures:
                    signatures.append(sig)
        if not signatures:
            signatures.append("ClamAV.Signature.Match")
        return ClamAVResult(
            available=True,
            status="infected",
            executable_path=str(exe),
            signatures=signatures,
            message=f"ClamAV detected {len(signatures)} known signature match(es).",
            raw_output=combined_output,
        )

    # Exit code 2 or unexpected return code
    err_detail = combined_output.splitlines()[-1][:240] if combined_output else f"exit code {proc.returncode}"
    return ClamAVResult(
        available=True,
        status="error",
        executable_path=str(exe),
        message=f"ClamAV returned an error ({err_detail}). Check that ClamAV signature databases are updated (freshclam).",
        raw_output=combined_output,
    )
