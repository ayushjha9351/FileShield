"""Scan pipeline orchestrator coordinating storage isolation, engines, cleanup, and persistence."""

from __future__ import annotations

import logging
import secrets
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scanner.clamav_scanner import scan_with_clamav
from scanner.classifier import classify_scan
from scanner.db import ScanDatabase
from scanner.hasher import extract_file_metadata
from scanner.validators import (
    ValidationError,
    generate_server_filename,
    is_path_within_directory,
    validate_uploaded_file,
)
from scanner.virustotal import lookup_hash_virustotal
from scanner.yara_scanner import scan_with_yara

logger = logging.getLogger(__name__)


def _safe_remove_dir(path: Path) -> None:
    """Safely remove an ephemeral scan directory without raising on cleanup errors."""
    try:
        if path.exists():
            shutil.rmtree(path, ignore_errors=False)
    except OSError as exc:
        logger.warning("Failed to remove temporary scan directory %s: %s", path.name, exc)


def _safe_remove_file(path: Path) -> None:
    """Safely remove an ephemeral scan file without raising."""
    try:
        if path.exists():
            path.unlink()
    except OSError as exc:
        logger.warning("Failed to remove temporary file %s: %s", path.name, exc)


def run_file_scan(
    *,
    source_stream_or_bytes: Any,
    original_filename: str,
    claimed_mime: str | None,
    config: type,
    db: ScanDatabase,
    enable_virustotal: bool = False,
    is_demo: bool = False,
) -> dict[str, Any]:
    """Save file into isolated temp storage, validate, hash, scan, persist, and clean up.

    Accepts either raw `bytes` or a Werkzeug `FileStorage` / file-like object with `.save()` or `.read()`.
    """
    start_time = time.perf_counter()
    scan_id = secrets.token_hex(12)
    upload_root = Path(config.UPLOAD_FOLDER).resolve()
    upload_root.mkdir(parents=True, exist_ok=True)

    # Create an isolated random directory inside uploads/ (outside static/).
    temp_dir_path = Path(tempfile.mkdtemp(prefix="fs_", dir=str(upload_root))).resolve()
    if not is_path_within_directory(temp_dir_path, upload_root):
        raise ValidationError("Internal storage path validation failed.", status_code=500)

    random_name = generate_server_filename()
    isolated_file = (temp_dir_path / random_name).resolve()
    if not is_path_within_directory(isolated_file, temp_dir_path):
        _safe_remove_dir(temp_dir_path)
        raise ValidationError("Invalid isolated filename path.", status_code=500)

    try:
        # Write bytes safely to isolated neutral `.scanbin` file (never executed).
        if isinstance(source_stream_or_bytes, (bytes, bytearray)):
            isolated_file.write_bytes(bytes(source_stream_or_bytes))
        elif hasattr(source_stream_or_bytes, "save"):
            source_stream_or_bytes.save(str(isolated_file))
        else:
            data = source_stream_or_bytes.read(config.MAX_CONTENT_LENGTH + 1)
            isolated_file.write_bytes(data)

        # 1. Strict policy, MIME, magic-byte, and read-only archive validation.
        validation = validate_uploaded_file(
            file_path=isolated_file,
            original_filename=original_filename,
            claimed_mime=claimed_mime,
            allowed_extensions=config.ALLOWED_EXTENSIONS,
            max_size_bytes=config.MAX_CONTENT_LENGTH,
            max_zip_entries=config.MAX_ZIP_ENTRIES,
            max_zip_uncompressed_mb=config.MAX_ZIP_UNCOMPRESSED_MB,
            max_zip_compression_ratio=config.MAX_ZIP_COMPRESSION_RATIO,
            max_archive_nesting_depth=config.MAX_ARCHIVE_NESTING_DEPTH,
        )

        # 2. Cryptographic hashes (SHA-256, SHA-1, MD5) & Shannon entropy metadata.
        metadata = extract_file_metadata(isolated_file, extension=validation.extension)

        # 3. Local ClamAV CLI scan (graceful fallback if unavailable or timed out).
        clamav_res = scan_with_clamav(
            file_path=isolated_file,
            configured_path=config.CLAMAV_PATH,
            timeout_seconds=config.CLAMAV_TIMEOUT_SECONDS,
        )

        # 4. Local YARA rule scan (graceful fallback if yara-python unavailable).
        yara_res = scan_with_yara(
            file_path=isolated_file,
            rules_dir=config.YARA_RULES_DIR,
            timeout_seconds=config.YARA_TIMEOUT_SECONDS,
        )

        # 5. Optional VirusTotal SHA-256 HASH LOOKUP ONLY (never uploads files).
        vt_res = lookup_hash_virustotal(
            sha256=metadata.sha256,
            api_key=config.VIRUSTOTAL_API_KEY,
            api_base=config.VIRUSTOTAL_API_BASE,
            timeout_seconds=config.VIRUSTOTAL_TIMEOUT_SECONDS,
            requested=bool(enable_virustotal),
        )

        # 6. Explainable risk score & verdict classification.
        classification = classify_scan(
            validation=validation,
            metadata=metadata,
            clamav=clamav_res,
            yara_res=yara_res,
            vt_res=vt_res,
        )

        duration_ms = int((time.perf_counter() - start_time) * 1000)
        created_at = datetime.now(timezone.utc).isoformat()

        record: dict[str, Any] = {
            "id": scan_id,
            "original_filename": validation.original_filename,
            "sanitized_filename": validation.sanitized_filename,
            "extension": validation.extension,
            "file_size": validation.file_size,
            "claimed_mime": validation.claimed_mime,
            "guessed_mime": validation.guessed_mime,
            "magic_type": validation.magic_type,
            "magic_label": validation.magic_label,
            "sha256": metadata.sha256,
            "sha1": metadata.sha1,
            "md5": metadata.md5,
            "entropy": round(metadata.entropy, 3),
            "verdict": classification.verdict,
            "risk_score": classification.risk_score,
            "risk_level": classification.risk_level,
            "summary": classification.summary,
            "primary_engine": classification.primary_engine,
            "matched_rules_summary": classification.matched_rules_summary,
            "scan_duration_ms": duration_ms,
            "is_demo": is_demo,
            "vt_requested": bool(enable_virustotal),
            "pdf_filename": None,
            "created_at": created_at,
            "details": {
                "validation": validation.to_dict(),
                "metadata": metadata.to_dict(),
                "engines": {
                    "clamav": clamav_res.to_dict(),
                    "yara": yara_res.to_dict(),
                    "virustotal": vt_res.to_dict(),
                },
                "classification": classification.to_dict(),
                "storage_policy": (
                    "Temporary isolated file deleted after scanning."
                    if config.DELETE_UPLOADS_AFTER_SCAN
                    else "Temporary isolated file retained outside web root."
                ),
            },
        }

        db.save_scan(record)
        logger.info(
            "Scan %s complete | file=%s | verdict=%s | score=%d | duration=%dms",
            scan_id,
            validation.sanitized_filename,
            classification.verdict,
            classification.risk_score,
            duration_ms,
        )
        return record
    finally:
        # SECURITY: Always remove temporary uploaded files after scanning by default.
        if config.DELETE_UPLOADS_AFTER_SCAN:
            _safe_remove_file(isolated_file)
            _safe_remove_dir(temp_dir_path)
