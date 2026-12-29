"""Unit tests for upload validation, filename sanitization, magic bytes, and safe ZIP checks."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from scanner.validators import (
    ValidationError,
    detect_magic_type,
    generate_server_filename,
    inspect_zip_safety,
    is_path_within_directory,
    sanitize_display_filename,
    validate_uploaded_file,
)


ALLOWED = ("exe", "dll", "pdf", "docx", "zip", "js", "py", "txt")


def test_sanitize_display_filename_blocks_traversal_and_special_chars() -> None:
    assert sanitize_display_filename("../../evil.exe") == "evil.exe"
    assert sanitize_display_filename(r"C:\Windows\System32\cmd.exe") == "cmd.exe"
    assert sanitize_display_filename("bad\x00name<script>.txt") == "bad_name_script_.txt"
    assert sanitize_display_filename("CON.txt") == "_CON.txt"
    assert sanitize_display_filename("   ...  ") == "unnamed_file"


def test_generate_server_filename_uses_neutral_suffix() -> None:
    name1 = generate_server_filename()
    name2 = generate_server_filename()
    assert name1 != name2
    assert name1.endswith(".scanbin")
    assert "/" not in name1 and "\\" not in name1


def test_is_path_within_directory(tmp_path: Path) -> None:
    base = tmp_path / "uploads"
    base.mkdir()
    inside = base / "abc.scanbin"
    outside = tmp_path / "secret.txt"
    assert is_path_within_directory(inside, base) is True
    assert is_path_within_directory(outside, base) is False
    assert is_path_within_directory(base / ".." / "secret.txt", base) is False


def test_rejects_disallowed_extension(tmp_path: Path) -> None:
    file_path = tmp_path / "sample.scanbin"
    file_path.write_text("hello", encoding="utf-8")
    with pytest.raises(ValidationError) as exc:
        validate_uploaded_file(file_path, "evil.vbs", "text/plain", ALLOWED, 1024 * 1024)
    assert exc.value.status_code == 400
    assert "not permitted" in exc.value.message.lower()


def test_rejects_empty_and_oversized_files(tmp_path: Path) -> None:
    empty = tmp_path / "empty.scanbin"
    empty.write_bytes(b"")
    with pytest.raises(ValidationError):
        validate_uploaded_file(empty, "empty.txt", "text/plain", ALLOWED, 1024)

    big = tmp_path / "big.scanbin"
    big.write_bytes(b"A" * 2048)
    with pytest.raises(ValidationError) as exc:
        validate_uploaded_file(big, "big.txt", "text/plain", ALLOWED, 1024)
    assert exc.value.status_code == 413


def test_detects_magic_signature_spoofing(tmp_path: Path) -> None:
    spoofed = tmp_path / "spoof.scanbin"
    spoofed.write_bytes(b"MZ\x90\x00dummy_not_real_exe")
    result = validate_uploaded_file(spoofed, "report.pdf", "application/pdf", ALLOWED, 1024 * 1024)
    assert result.signature_mismatch is True
    assert result.magic_type == "mz_unknown"
    assert any("mismatch" in w.lower() for w in result.warnings)


def test_detects_pdf_and_docx_magic(tmp_path: Path) -> None:
    pdf = tmp_path / "doc.scanbin"
    pdf.write_bytes(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n")
    assert detect_magic_type(pdf)[0] == "pdf"

    docx = tmp_path / "doc2.scanbin"
    with zipfile.ZipFile(docx, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/document.xml", "<w:document/>")
    assert detect_magic_type(docx)[0] == "docx"


def test_zip_safety_detects_bomb_ratio_and_traversal_without_extracting(tmp_path: Path) -> None:
    archive = tmp_path / "risky.scanbin"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../escape.txt", "A" * 200_000)
        zf.writestr("inner.zip", b"PK\x05\x06" + b"\x00" * 18)
        zf.writestr("payload.exe", b"dummy")
    archive.write_bytes(buf.getvalue())

    info = inspect_zip_safety(archive, max_entries=50, max_uncompressed_bytes=10 * 1024 * 1024, max_compression_ratio=50)
    assert info.is_zip is True
    assert info.valid_zip is True
    assert info.traversal_entries
    assert info.nested_archives
    assert info.executable_entries
    assert info.max_compression_ratio > 50
    assert any("zip bomb" in f.lower() for f in info.suspicious_flags)
    # Ensure nothing was extracted beside the archive
    assert not (tmp_path / "escape.txt").exists()
