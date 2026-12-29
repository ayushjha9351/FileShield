"""Local YARA heuristic & signature rule scanning integration.

Note on heuristic rules:
YARA matches indicate pattern similarity to rules authored by analysts or educators.
Heuristic matches alone are NOT definitive proof that a file is malicious — always
interpret them alongside file provenance, signatures, and behavioral context.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

try:
    import yara  # type: ignore[import-not-found]

    YARA_AVAILABLE = True
    YARA_VERSION = getattr(yara, "__version__", "unknown")
except ImportError:
    yara = None
    YARA_AVAILABLE = False
    YARA_VERSION = None


@dataclass
class YaraMatch:
    """Single YARA rule match with explainable metadata."""

    rule: str
    namespace: str
    severity: str
    category: str
    description: str
    tags: list[str] = field(default_factory=list)
    strings_matched: list[str] = field(default_factory=list)
    heuristic: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "namespace": self.namespace,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "tags": self.tags,
            "strings_matched": self.strings_matched[:8],
            "heuristic": self.heuristic,
        }


@dataclass
class YaraResult:
    """Normalized result returned by the YARA scanning engine."""

    engine: str = "YARA"
    available: bool = False
    status: str = "unavailable"  # clean | matched | error | timeout | unavailable
    rules_loaded: int = 0
    rule_files: list[str] = field(default_factory=list)
    matches: list[YaraMatch] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "engine": self.engine,
            "available": self.available,
            "status": self.status,
            "rules_loaded": self.rules_loaded,
            "rule_files": self.rule_files,
            "matches": [m.to_dict() for m in self.matches],
            "message": self.message,
            "disclaimer": (
                "YARA heuristic matches indicate suspicious patterns for review "
                "and are NOT definitive proof of malware."
            ),
        }


def list_yara_rule_files(rules_dir: Path) -> list[Path]:
    """Return sorted list of `.yar` and `.yara` rule files inside rules_dir."""
    directory = Path(rules_dir)
    if not directory.is_dir():
        return []
    files = sorted(
        path for path in directory.iterdir()
        if path.is_file() and path.suffix.lower() in {".yar", ".yara"}
    )
    return files


def _compile_rules(rules_dir: Path) -> tuple[Any | None, list[str], str | None]:
    """Compile all YARA rule files safely with namespaces."""
    rule_files = list_yara_rule_files(rules_dir)
    if not rule_files:
        return None, [], f"No YARA rule files (.yar/.yara) found in {rules_dir}."

    filepaths = {path.stem: str(path.resolve()) for path in rule_files}
    try:
        compiled = yara.compile(filepaths=filepaths)
        return compiled, [p.name for p in rule_files], None
    except Exception as exc:
        logger.exception("YARA rule compilation failed: %s", exc)
        return None, [p.name for p in rule_files], f"Failed to compile YARA rules: {exc}"


def get_yara_status(rules_dir: Path) -> dict[str, Any]:
    """Return current YARA availability, version, and rule summary for UI diagnostics."""
    rule_files = list_yara_rule_files(rules_dir)
    if not YARA_AVAILABLE:
        return {
            "engine": "YARA",
            "available": False,
            "status": "unavailable",
            "version": None,
            "rule_count": len(rule_files),
            "rule_files": [p.name for p in rule_files],
            "message": (
                "Python package `yara-python` is not installed. "
                "Install it with `pip install yara-python` to enable heuristic rule scanning."
            ),
        }

    compiled, names, err = _compile_rules(rules_dir)
    if err or compiled is None:
        return {
            "engine": "YARA",
            "available": True,
            "status": "error",
            "version": YARA_VERSION,
            "rule_count": len(names),
            "rule_files": names,
            "message": err or "YARA rules could not be compiled.",
        }

    return {
        "engine": "YARA",
        "available": True,
        "status": "ready",
        "version": YARA_VERSION,
        "rule_count": len(names),
        "rule_files": names,
        "message": f"YARA engine ready with {len(names)} compiled rule file(s).",
    }


def _extract_matched_string_ids(match_obj: Any) -> list[str]:
    """Safely extract string identifier names without exposing raw binary payloads."""
    ids: list[str] = []
    raw_strings = getattr(match_obj, "strings", []) or []
    for item in raw_strings:
        if hasattr(item, "identifier"):
            ident = str(item.identifier)
        elif isinstance(item, tuple) and len(item) >= 2:
            ident = str(item[1])
        else:
            continue
        if ident not in ids:
            ids.append(ident)
    return ids[:10]


def scan_with_yara(
    file_path: Path,
    rules_dir: Path,
    timeout_seconds: int = 15,
) -> YaraResult:
    """Scan an isolated file against compiled local YARA rules with a strict timeout."""
    rule_files = list_yara_rule_files(rules_dir)
    if not YARA_AVAILABLE:
        return YaraResult(
            available=False,
            status="unavailable",
            rules_loaded=len(rule_files),
            rule_files=[p.name for p in rule_files],
            message=(
                "YARA engine is unavailable because `yara-python` is not installed. "
                "Heuristic rule scanning was skipped."
            ),
        )

    target = Path(file_path).resolve()
    if not target.is_file():
        return YaraResult(
            available=True,
            status="error",
            rule_files=[p.name for p in rule_files],
            message="Target file could not be read prior to YARA scan.",
        )

    compiled, names, err = _compile_rules(rules_dir)
    if err or compiled is None:
        return YaraResult(
            available=True,
            status="error",
            rules_loaded=0,
            rule_files=names,
            message=err or "YARA rules failed to compile.",
        )

    try:
        raw_matches = compiled.match(str(target), timeout=timeout_seconds)
    except Exception as exc:
        err_name = type(exc).__name__
        if "Timeout" in err_name:
            return YaraResult(
                available=True,
                status="timeout",
                rules_loaded=len(names),
                rule_files=names,
                message=f"YARA scan timed out after {timeout_seconds} seconds.",
            )
        logger.exception("YARA scan error: %s", exc)
        return YaraResult(
            available=True,
            status="error",
            rules_loaded=len(names),
            rule_files=names,
            message=f"YARA scanning error: {exc}",
        )

    parsed_matches: list[YaraMatch] = []
    for match_obj in raw_matches:
        meta = getattr(match_obj, "meta", {}) or {}
        severity = str(meta.get("severity", "medium")).lower()
        if severity not in {"low", "medium", "high", "critical"}:
            severity = "medium"
        is_heuristic = str(meta.get("heuristic", "true")).lower() not in {"false", "0", "no"}
        parsed_matches.append(
            YaraMatch(
                rule=str(match_obj.rule),
                namespace=str(match_obj.namespace),
                severity=severity,
                category=str(meta.get("category", "heuristic")),
                description=str(meta.get("description", "Matched local YARA detection rule.")),
                tags=[str(t) for t in getattr(match_obj, "tags", []) or []],
                strings_matched=_extract_matched_string_ids(match_obj),
                heuristic=is_heuristic,
            )
        )

    if parsed_matches:
        return YaraResult(
            available=True,
            status="matched",
            rules_loaded=len(names),
            rule_files=names,
            matches=parsed_matches,
            message=f"Matched {len(parsed_matches)} YARA rule(s). Review matches — heuristics are not definitive proof.",
        )

    return YaraResult(
        available=True,
        status="clean",
        rules_loaded=len(names),
        rule_files=names,
        matches=[],
        message=f"No YARA rules matched across {len(names)} rule file(s).",
    )
