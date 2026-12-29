"""Explainable risk scoring and verdict classification engine.

Verdicts:
- CLEAN: No threat indicators detected by available engines (NOT a guarantee of safety).
- SUSPICIOUS: Heuristic YARA matches, signature/MIME mismatch, high entropy, or risky archive traits.
- MALICIOUS: Known malware signature match (ClamAV), non-heuristic critical rule (e.g., EICAR test),
             or multiple VirusTotal vendor detections.
- SCAN ERROR: No detection engines succeeded and/or a critical scan failure prevented analysis.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from scanner.clamav_scanner import ClamAVResult
from scanner.hasher import FileMetadata
from scanner.validators import ValidationResult
from scanner.virustotal import VirusTotalResult
from scanner.yara_scanner import YaraResult

VERDICT_CLEAN = "CLEAN"
VERDICT_SUSPICIOUS = "SUSPICIOUS"
VERDICT_MALICIOUS = "MALICIOUS"
VERDICT_SCAN_ERROR = "SCAN ERROR"

YARA_SEVERITY_WEIGHTS = {
    "low": 15,
    "medium": 25,
    "high": 40,
    "critical": 60,
}


@dataclass
class RiskFactor:
    """Single itemized contribution to the explainable risk score."""

    source: str
    label: str
    points: int
    severity: str  # info | low | medium | high | critical
    explanation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "label": self.label,
            "points": self.points,
            "severity": self.severity,
            "explanation": self.explanation,
        }


@dataclass
class ClassificationResult:
    """Final explainable verdict and risk score breakdown."""

    verdict: str
    risk_score: int
    risk_level: str
    primary_engine: str
    matched_rules_summary: str
    summary: str
    disclaimer: str
    risk_factors: list[RiskFactor] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "primary_engine": self.primary_engine,
            "matched_rules_summary": self.matched_rules_summary,
            "summary": self.summary,
            "disclaimer": self.disclaimer,
            "risk_factors": [rf.to_dict() for rf in self.risk_factors],
        }


def _score_to_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 20:
        return "Moderate"
    return "Low"


def classify_scan(
    validation: ValidationResult,
    metadata: FileMetadata,
    clamav: ClamAVResult,
    yara_res: YaraResult,
    vt_res: VirusTotalResult,
) -> ClassificationResult:
    """Combine static checks and engine results into an explainable verdict."""
    factors: list[RiskFactor] = []
    matched_labels: list[str] = []
    engines_triggered: list[str] = []

    has_confirmed_malicious = False
    has_suspicious_indicator = False

    # 1. ClamAV signature results
    if clamav.status == "infected":
        has_confirmed_malicious = True
        engines_triggered.append("ClamAV")
        for sig in clamav.signatures:
            matched_labels.append(sig)
        factors.append(
            RiskFactor(
                source="ClamAV",
                label=f"Known signature match: {', '.join(clamav.signatures[:3])}",
                points=90,
                severity="critical",
                explanation=(
                    "ClamAV matched a known signature in its local malware/test database. "
                    "High confidence indicator, though test signatures (like EICAR) are harmless."
                ),
            )
        )

    # 2. YARA rule matches
    if yara_res.status == "matched" and yara_res.matches:
        engines_triggered.append("YARA")
        yara_points_budget = 65  # Cap cumulative heuristic points so heuristics alone stay below certainty
        yara_points_used = 0
        for match in yara_res.matches:
            matched_labels.append(match.rule)
            weight = YARA_SEVERITY_WEIGHTS.get(match.severity, 25)
            if not match.heuristic and match.severity == "critical":
                # Non-heuristic exact signature rule (e.g., EICAR standard test pattern)
                has_confirmed_malicious = True
                applied = 85
                factors.append(
                    RiskFactor(
                        source="YARA",
                        label=f"Signature rule: {match.rule}",
                        points=applied,
                        severity="critical",
                        explanation=match.description,
                    )
                )
            else:
                has_suspicious_indicator = True
                applied = min(weight, max(0, yara_points_budget - yara_points_used))
                yara_points_used += applied
                factors.append(
                    RiskFactor(
                        source="YARA (Heuristic)",
                        label=f"Rule match: {match.rule}",
                        points=applied,
                        severity=match.severity,
                        explanation=(
                            f"{match.description} (Heuristic match — NOT definitive proof of malware.)"
                        ),
                    )
                )

    # 3. VirusTotal hash lookup results (optional)
    if vt_res.status == "found":
        if vt_res.malicious >= 3:
            has_confirmed_malicious = True
            engines_triggered.append("VirusTotal")
            matched_labels.append(f"VT:{vt_res.malicious}/{vt_res.total_engines}")
            factors.append(
                RiskFactor(
                    source="VirusTotal (Hash Lookup)",
                    label=f"{vt_res.malicious} malicious vendor detections",
                    points=min(85, 50 + vt_res.malicious * 4),
                    severity="critical",
                    explanation=(
                        f"{vt_res.malicious} of {vt_res.total_engines} engines on VirusTotal flagged "
                        "this SHA-256 hash as malicious. Lookup sent hash only; file was not uploaded."
                    ),
                )
            )
        elif vt_res.malicious >= 1 or vt_res.suspicious >= 1:
            has_suspicious_indicator = True
            engines_triggered.append("VirusTotal")
            matched_labels.append(f"VT:{vt_res.malicious}m/{vt_res.suspicious}s")
            factors.append(
                RiskFactor(
                    source="VirusTotal (Hash Lookup)",
                    label=f"{vt_res.malicious} malicious, {vt_res.suspicious} suspicious vendor detections",
                    points=35,
                    severity="high" if vt_res.malicious else "medium",
                    explanation=(
                        "A small number of third-party engines flagged this SHA-256 hash. "
                        "Could be a new threat or a false positive; verify file provenance."
                    ),
                )
            )

    # 4. File signature spoofing / MIME mismatch
    if validation.signature_mismatch:
        has_suspicious_indicator = True
        engines_triggered.append("FileValidator")
        matched_labels.append("SignatureMismatch")
        factors.append(
            RiskFactor(
                source="File Validation",
                label=f"Extension/signature mismatch (.{validation.extension} vs {validation.magic_type})",
                points=35,
                severity="high",
                explanation=(
                    f"Filename claims '.{validation.extension}' but magic bytes indicate '{validation.magic_label}'. "
                    "Disguising file types is a common evasion technique."
                ),
            )
        )
    elif validation.mime_mismatch:
        factors.append(
            RiskFactor(
                source="File Validation",
                label=f"Unexpected MIME header ({validation.claimed_mime})",
                points=10,
                severity="low",
                explanation=(
                    f"The browser reported '{validation.claimed_mime}', which is unusual for '.{validation.extension}' files. "
                    "This can happen with misconfigured clients or deliberate MIME spoofing."
                ),
            )
        )

    # 5. Archive safety anomalies (anti-ZIP-bomb, Zip Slip, nested/encrypted entries)
    arch = validation.archive_info
    if arch.is_zip and arch.suspicious_flags:
        if (
            arch.traversal_entries
            or arch.max_compression_ratio > 100
            or arch.total_uncompressed_bytes > 100 * 1024 * 1024
        ):
            has_suspicious_indicator = True
            engines_triggered.append("ArchiveGuard")
            matched_labels.append("ArchiveAnomaly")
            factors.append(
                RiskFactor(
                    source="Archive Guard",
                    label="High-risk archive structure (ZIP bomb / traversal indicator)",
                    points=40,
                    severity="high",
                    explanation="; ".join(arch.suspicious_flags),
                )
            )
        elif arch.encrypted_entries or arch.nested_archives or arch.executable_entries:
            has_suspicious_indicator = True
            engines_triggered.append("ArchiveGuard")
            matched_labels.append("ArchiveWarning")
            factors.append(
                RiskFactor(
                    source="Archive Guard",
                    label="Potentially risky archive contents (not extracted)",
                    points=20,
                    severity="medium",
                    explanation="; ".join(arch.suspicious_flags),
                )
            )

    # 6. Elevated Shannon entropy (excluding compressed containers)
    if metadata.high_entropy:
        has_suspicious_indicator = True
        factors.append(
            RiskFactor(
                source="Entropy Analysis",
                label=f"High Shannon entropy ({metadata.entropy:.2f} bits/byte)",
                points=15,
                severity="low",
                explanation=metadata.entropy_note,
            )
        )

    # Determine whether at least one real scanning engine ran successfully
    clamav_ok = clamav.status in {"clean", "infected"}
    yara_ok = yara_res.status in {"clean", "matched"}
    vt_ok = vt_res.status in {"found", "not_found"}
    clamav_failed = clamav.status in {"error", "timeout"}
    yara_failed = yara_res.status in {"error", "timeout"}

    no_engine_succeeded = not (clamav_ok or yara_ok or vt_ok)
    risk_score = min(100, sum(f.points for f in factors))

    # Verdict precedence
    if has_confirmed_malicious:
        verdict = VERDICT_MALICIOUS
        risk_score = max(risk_score, 80)
        summary = (
            "Known threat signature(s) or high-confidence indicators were matched. "
            "Do not open or execute this file. Quarantine or delete it unless it is an intentional test file (e.g., EICAR)."
        )
    elif has_suspicious_indicator or risk_score >= 25:
        verdict = VERDICT_SUSPICIOUS
        risk_score = max(risk_score, 25)
        summary = (
            "Heuristic, structural, or validation indicators require manual review. "
            "These findings are NOT definitive proof of malware, so verify the file's origin before trusting it."
        )
    elif no_engine_succeeded and (clamav_failed or yara_failed or (not clamav_ok and not yara_ok)):
        verdict = VERDICT_SCAN_ERROR
        summary = (
            "No local malware scanning engine completed successfully. "
            "Check the Engines page to install/configure ClamAV or `yara-python` and try again."
        )
        factors.append(
            RiskFactor(
                source="Scanner Orchestrator",
                label="Incomplete scan coverage",
                points=0,
                severity="info",
                explanation="ClamAV and YARA were either unavailable or returned errors; result cannot be marked CLEAN.",
            )
        )
    else:
        verdict = VERDICT_CLEAN
        active_engines = []
        if clamav_ok:
            active_engines.append("ClamAV")
        if yara_ok:
            active_engines.append("YARA")
        if vt_ok:
            active_engines.append("VirusTotal")
        summary = (
            f"No known signatures or suspicious indicators were detected by {', '.join(active_engines)}. "
            "This does NOT guarantee the file is completely safe — unknown or obfuscated threats may evade static checks."
        )
        if not clamav_ok:
            factors.append(
                RiskFactor(
                    source="Coverage Note",
                    label="ClamAV unavailable (partial coverage)",
                    points=0,
                    severity="info",
                    explanation="ClamAV CLI was not available during this scan; only YARA/static checks ran.",
                )
            )
        if not yara_ok:
            factors.append(
                RiskFactor(
                    source="Coverage Note",
                    label="YARA unavailable (partial coverage)",
                    points=0,
                    severity="info",
                    explanation="`yara-python` was not available during this scan; only ClamAV/static checks ran.",
                )
            )

    risk_level = _score_to_level(risk_score)
    primary_engine = ", ".join(engines_triggered) if engines_triggered else (
        "ClamAV" if clamav_ok else ("YARA" if yara_ok else ("VirusTotal" if vt_ok else "None (Error)"))
    )
    matched_rules_summary = ", ".join(matched_labels[:5]) if matched_labels else "None"

    disclaimer = (
        "Explainable risk scores estimate static indicator density (0–100) and do NOT represent a mathematical "
        "probability of safety or malice. FileShield cannot detect every malware family, zero-day threat, or "
        "dynamically loaded payload."
    )

    return ClassificationResult(
        verdict=verdict,
        risk_score=risk_score,
        risk_level=risk_level,
        primary_engine=primary_engine,
        matched_rules_summary=matched_rules_summary,
        summary=summary,
        disclaimer=disclaimer,
        risk_factors=factors,
    )
