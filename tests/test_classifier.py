"""Unit tests for explainable risk scoring and verdict classification."""

from __future__ import annotations

from scanner.clamav_scanner import ClamAVResult
from scanner.classifier import (
    VERDICT_CLEAN,
    VERDICT_MALICIOUS,
    VERDICT_SCAN_ERROR,
    VERDICT_SUSPICIOUS,
    classify_scan,
)
from scanner.hasher import FileMetadata
from scanner.validators import ArchiveInspection, ValidationResult
from scanner.virustotal import VirusTotalResult
from scanner.yara_scanner import YaraMatch, YaraResult


def _base_validation(sig_mismatch: bool = False) -> ValidationResult:
    return ValidationResult(
        original_filename="notes.txt",
        sanitized_filename="notes.txt",
        extension="txt",
        claimed_mime="text/plain",
        guessed_mime="text/plain",
        magic_type="mz_unknown" if sig_mismatch else "text",
        magic_label="DOS/MZ" if sig_mismatch else "Plain Text",
        file_size=128,
        mime_mismatch=False,
        signature_mismatch=sig_mismatch,
        warnings=[],
        archive_info=ArchiveInspection(is_zip=False),
    )


def _base_meta(high_entropy: bool = False) -> FileMetadata:
    return FileMetadata(
        sha256="b" * 64,
        sha1="c" * 40,
        md5="d" * 32,
        file_size=128,
        entropy=7.6 if high_entropy else 4.2,
        high_entropy=high_entropy,
        entropy_note="test note",
        collected_at="2026-01-01T00:00:00+00:00",
    )


def test_classify_clean_includes_non_guarantee_disclaimer() -> None:
    res = classify_scan(
        _base_validation(),
        _base_meta(),
        ClamAVResult(available=True, status="clean"),
        YaraResult(available=True, status="clean"),
        VirusTotalResult(status="skipped"),
    )
    assert res.verdict == VERDICT_CLEAN
    assert res.risk_score == 0
    assert "does not guarantee" in res.summary.lower()


def test_classify_scan_error_when_no_engine_available() -> None:
    res = classify_scan(
        _base_validation(),
        _base_meta(),
        ClamAVResult(available=False, status="unavailable"),
        YaraResult(available=False, status="unavailable"),
        VirusTotalResult(status="skipped"),
    )
    assert res.verdict == VERDICT_SCAN_ERROR


def test_classify_suspicious_on_yara_heuristic_and_spoofing() -> None:
    yara_hit = YaraResult(
        available=True,
        status="matched",
        matches=[
            YaraMatch(
                rule="Heuristic_Obfuscated_JavaScript_Loader",
                namespace="suspicious_scripts",
                severity="medium",
                category="script_heuristic",
                description="Obfuscated JS indicators.",
                heuristic=True,
            )
        ],
    )
    res = classify_scan(
        _base_validation(sig_mismatch=True),
        _base_meta(),
        ClamAVResult(available=False, status="unavailable"),
        yara_hit,
        VirusTotalResult(status="skipped"),
    )
    assert res.verdict == VERDICT_SUSPICIOUS
    assert res.risk_score >= 50
    assert len(res.risk_factors) >= 2


def test_classify_malicious_on_clamav_signature() -> None:
    res = classify_scan(
        _base_validation(),
        _base_meta(),
        ClamAVResult(available=True, status="infected", signatures=["Win.Test.EICAR_HDB-1"]),
        YaraResult(available=True, status="clean"),
        VirusTotalResult(status="skipped"),
    )
    assert res.verdict == VERDICT_MALICIOUS
    assert res.risk_score >= 80
    assert "Win.Test.EICAR_HDB-1" in res.matched_rules_summary


def test_classify_malicious_on_virustotal_consensus() -> None:
    res = classify_scan(
        _base_validation(),
        _base_meta(),
        ClamAVResult(available=True, status="clean"),
        YaraResult(available=True, status="clean"),
        VirusTotalResult(configured=True, requested=True, status="found", malicious=8, total_engines=70),
    )
    assert res.verdict == VERDICT_MALICIOUS
    assert res.risk_score >= 80
