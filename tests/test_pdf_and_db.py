"""Unit tests for SQLite persistence and downloadable PDF report generation."""

from __future__ import annotations

from pathlib import Path

from scanner.db import ScanDatabase
from scanner.pdf_report import REPORTLAB_AVAILABLE, generate_pdf_report


def _sample_record(scan_id: str = "abcdef0123456789abcdef01", verdict: str = "SUSPICIOUS") -> dict:
    return {
        "id": scan_id,
        "original_filename": "test' OR 1=1; --.js",
        "sanitized_filename": "test' OR 1=1; --.js",
        "extension": "js",
        "file_size": 256,
        "claimed_mime": "text/javascript",
        "guessed_mime": "text/javascript",
        "magic_type": "text",
        "magic_label": "Plain Text / Script",
        "sha256": "1" * 64,
        "sha1": "2" * 40,
        "md5": "3" * 32,
        "entropy": 4.5,
        "verdict": verdict,
        "risk_score": 35,
        "risk_level": "Moderate",
        "summary": "Heuristic indicator requires review.",
        "primary_engine": "YARA",
        "matched_rules_summary": "Heuristic_Obfuscated_JavaScript_Loader",
        "scan_duration_ms": 42,
        "is_demo": True,
        "vt_requested": False,
        "pdf_filename": None,
        "created_at": "2026-12-29T06:00:00+00:00",
        "details": {
            "validation": {"warnings": []},
            "metadata": {"entropy_note": "Normal"},
            "engines": {
                "clamav": {"status": "unavailable", "message": "Not installed", "signatures": []},
                "yara": {"status": "matched", "message": "1 match", "matches": [{"rule": "Heuristic_Obfuscated_JavaScript_Loader"}]},
                "virustotal": {"status": "skipped", "message": "Offline"},
            },
            "classification": {
                "risk_factors": [
                    {
                        "source": "YARA (Heuristic)",
                        "label": "Heuristic_Obfuscated_JavaScript_Loader",
                        "points": 35,
                        "severity": "medium",
                        "explanation": "Educational pattern match.",
                    }
                ],
                "disclaimer": "Not definitive proof of malware.",
            },
        },
    }


def test_db_crud_filter_and_sqli_safety(tmp_path: Path) -> None:
    db = ScanDatabase(tmp_path / "test.db")
    rec1 = _sample_record("111111111111111111111111", verdict="SUSPICIOUS")
    rec2 = _sample_record("222222222222222222222222", verdict="CLEAN")
    rec2["sanitized_filename"] = "clean_notes.txt"
    rec2["sha256"] = "9" * 64

    db.save_scan(rec1)
    db.save_scan(rec2)

    all_rows, total = db.list_scans()
    assert total == 2
    assert len(all_rows) == 2

    only_clean, clean_total = db.list_scans(verdict="CLEAN")
    assert clean_total == 1
    assert only_clean[0]["sanitized_filename"] == "clean_notes.txt"

    search_rows, search_total = db.list_scans(search="99999999")
    assert search_total == 1

    # Attempt SQL injection through search term — must return 0 safely without dropping table
    sqli_rows, sqli_total = db.list_scans(search="' OR '1'='1")
    assert sqli_total == 0
    assert db.get_statistics()["total_scans"] == 2

    deleted = db.delete_scan(rec1["id"])
    assert deleted is not None
    assert db.get_scan(rec1["id"]) is None


def test_pdf_report_generation(tmp_path: Path) -> None:
    if not REPORTLAB_AVAILABLE:
        return
    rec = _sample_record()
    pdf_path = generate_pdf_report(rec, tmp_path / "reports")
    assert pdf_path.is_file()
    assert pdf_path.read_bytes().startswith(b"%PDF-")
