"""Harmless synthetic demo samples for safe educational testing of FileShield.

SAFETY GUARANTEE:
- Contains ZERO real malware or malicious code.
- Samples are generated strictly in memory as inert text/ZIP bytes for exercising
  FileShield's real validation, hashing, archive guard, and YARA heuristic rules.
"""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass


@dataclass(frozen=True)
class DemoSample:
    """Descriptor for an inert educational test sample."""

    sample_id: str
    title: str
    filename: str
    mime_type: str
    expected_outcome: str
    description: str


DEMO_SAMPLES: dict[str, DemoSample] = {
    "clean_txt": DemoSample(
        sample_id="clean_txt",
        title="Harmless Notes Document",
        filename="project_notes_demo.txt",
        mime_type="text/plain",
        expected_outcome="CLEAN",
        description="Ordinary plain-text file with no suspicious signatures or heuristic patterns.",
    ),
    "heuristic_script": DemoSample(
        sample_id="heuristic_script",
        title="Heuristic Script Pattern (Inert)",
        filename="suspicious_demo.js",
        mime_type="text/javascript",
        expected_outcome="SUSPICIOUS",
        description=(
            "Commented-only inert JavaScript containing benign educational keywords "
            "(e.g., eval/atob/powershell text patterns) that trigger FileShield's YARA heuristic rules."
        ),
    ),
    "spoofed_extension": DemoSample(
        sample_id="spoofed_extension",
        title="Disguised Header Spoofing Sample",
        filename="invoice_demo.pdf",
        mime_type="application/pdf",
        expected_outcome="SUSPICIOUS",
        description=(
            "Harmless dummy file starting with an 'MZ' magic-byte prefix while named '.pdf' "
            "to demonstrate extension/signature spoofing detection (not an executable)."
        ),
    ),
    "nested_zip": DemoSample(
        sample_id="nested_zip",
        title="Archive With Nested Container (Inert)",
        filename="nested_bundle_demo.zip",
        mime_type="application/zip",
        expected_outcome="SUSPICIOUS",
        description=(
            "Tiny harmless ZIP containing an empty inner '.zip' and a dummy text entry "
            "to demonstrate read-only ZIP inspection without automatic extraction."
        ),
    ),
}


def list_demo_samples() -> list[dict[str, str]]:
    """Return UI-friendly list of built-in harmless demo samples."""
    return [
        {
            "id": s.sample_id,
            "title": s.title,
            "filename": s.filename,
            "expected_outcome": s.expected_outcome,
            "description": s.description,
        }
        for s in DEMO_SAMPLES.values()
    ]


def build_demo_sample_bytes(sample_id: str) -> tuple[DemoSample, bytes]:
    """Generate inert byte content for a requested demo sample ID."""
    if sample_id not in DEMO_SAMPLES:
        raise KeyError(f"Unknown demo sample '{sample_id}'.")
    sample = DEMO_SAMPLES[sample_id]

    if sample_id == "clean_txt":
        content = (
            "FileShield Educational Clean Sample\n"
            "===================================\n"
            "This harmless text file is generated in memory to demonstrate normal\n"
            "file validation, SHA-256 hashing, entropy calculation, and scanning.\n"
            "No executable code or suspicious patterns are present.\n"
        ).encode("utf-8")
        return sample, content

    if sample_id == "heuristic_script":
        # Strictly inert comments/strings — never executes anything and contains zero malware.
        content = (
            "// FileShield Inert Educational Demo — NOT Malware\n"
            "// Demonstrates how static YARA heuristics flag risky string patterns.\n"
            "const note = 'Example indicators only (never executed):';\n"
            "const keywords = ['eval(', 'atob(', 'FromBase64String', 'powershell -enc', 'WScript.Shell'];\n"
            "console.log(note, keywords.length);\n"
        ).encode("utf-8")
        return sample, content

    if sample_id == "spoofed_extension":
        # Inert dummy bytes starting with 'MZ' to trigger signature-vs-extension spoofing detection.
        # Not a valid PE executable (no PE header, zero executable code).
        content = (
            b"MZ\x90\x00"
            b"FILESHIELD_INERT_SPOOF_DEMO_ONLY_NOT_A_REAL_EXECUTABLE_FILE\n"
            b"This file tests FileShield magic-byte vs .pdf extension mismatch detection.\n"
        )
        return sample, content

    if sample_id == "nested_zip":
        inner_buf = io.BytesIO()
        with zipfile.ZipFile(inner_buf, "w", compression=zipfile.ZIP_DEFLATED) as inner_zf:
            inner_zf.writestr("inner_readme.txt", "Harmless inner text file.\n")
        outer_buf = io.BytesIO()
        with zipfile.ZipFile(outer_buf, "w", compression=zipfile.ZIP_DEFLATED) as outer_zf:
            outer_zf.writestr("outer_note.txt", "Harmless outer archive note.\n")
            outer_zf.writestr("inner_archive.zip", inner_buf.getvalue())
        return sample, outer_buf.getvalue()

    raise KeyError(f"Unhandled demo sample '{sample_id}'.")
