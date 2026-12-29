"""Strict upload validation, filename sanitization, magic-byte inspection, and safe ZIP checks.

Security guarantees:
- Never executes, imports, renders, or extracts uploaded files.
- Uses random server-side filenames with a neutral extension (`.scanbin`).
- Prevents path traversal by stripping all directory components and verifying resolved paths.
- Inspects ZIP central directory metadata only (never extracts archive contents).
"""

from __future__ import annotations

import mimetypes
import re
import secrets
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable


class ValidationError(Exception):
    """Raised when an uploaded file fails mandatory upload policy checks."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


# Neutral extension for temporary server-side storage so OS never executes/opens the file.
SAFE_STORAGE_SUFFIX = ".scanbin"

# Expected MIME types (lowercased) mapped by allowed extension.
ALLOWED_MIME_MAP: dict[str, set[str]] = {
    "exe": {
        "application/x-msdownload",
        "application/vnd.microsoft.portable-executable",
        "application/x-dosexec",
        "application/x-executable",
        "application/octet-stream",
    },
    "dll": {
        "application/x-msdownload",
        "application/vnd.microsoft.portable-executable",
        "application/x-dosexec",
        "application/x-sharedlib",
        "application/octet-stream",
    },
    "pdf": {
        "application/pdf",
        "application/octet-stream",
    },
    "docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
        "application/octet-stream",
    },
    "zip": {
        "application/zip",
        "application/x-zip-compressed",
        "application/x-zip",
        "application/octet-stream",
    },
    "js": {
        "text/javascript",
        "application/javascript",
        "application/x-javascript",
        "text/plain",
        "application/octet-stream",
    },
    "py": {
        "text/x-python",
        "application/x-python-code",
        "text/x-script.python",
        "text/plain",
        "application/octet-stream",
    },
    "txt": {
        "text/plain",
        "application/octet-stream",
    },
}

# Expected magic-byte categories mapped by allowed extension.
EXPECTED_MAGIC_BY_EXT: dict[str, set[str]] = {
    "exe": {"pe_exe", "pe_dll", "mz_unknown"},
    "dll": {"pe_dll", "pe_exe", "mz_unknown"},
    "pdf": {"pdf"},
    "docx": {"docx", "zip"},
    "zip": {"zip", "docx"},
    "js": {"text"},
    "py": {"text"},
    "txt": {"text"},
}

NESTED_ARCHIVE_EXTENSIONS = frozenset({
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab", ".iso", ".jar", ".docx", ".xlsx", ".pptx"
})

DISALLOWED_NAME_CHARS = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]+')
WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


@dataclass
class ArchiveInspection:
    """Result of safe, read-only ZIP central directory inspection."""

    is_zip: bool = False
    valid_zip: bool = True
    entry_count: int = 0
    total_compressed_bytes: int = 0
    total_uncompressed_bytes: int = 0
    max_compression_ratio: float = 0.0
    encrypted_entries: int = 0
    traversal_entries: list[str] = field(default_factory=list)
    nested_archives: list[str] = field(default_factory=list)
    executable_entries: list[str] = field(default_factory=list)
    suspicious_flags: list[str] = field(default_factory=list)
    error_message: str | None = None

    def to_dict(self) -> dict:
        return {
            "is_zip": self.is_zip,
            "valid_zip": self.valid_zip,
            "entry_count": self.entry_count,
            "total_compressed_bytes": self.total_compressed_bytes,
            "total_uncompressed_bytes": self.total_uncompressed_bytes,
            "max_compression_ratio": round(self.max_compression_ratio, 2),
            "encrypted_entries": self.encrypted_entries,
            "traversal_entries": self.traversal_entries[:10],
            "nested_archives": self.nested_archives[:10],
            "executable_entries": self.executable_entries[:10],
            "suspicious_flags": self.suspicious_flags,
            "error_message": self.error_message,
        }


@dataclass
class ValidationResult:
    """Structured result from validating an uploaded file."""

    original_filename: str
    sanitized_filename: str
    extension: str
    claimed_mime: str
    guessed_mime: str
    magic_type: str
    magic_label: str
    file_size: int
    mime_mismatch: bool
    signature_mismatch: bool
    warnings: list[str] = field(default_factory=list)
    archive_info: ArchiveInspection = field(default_factory=ArchiveInspection)

    def to_dict(self) -> dict:
        return {
            "original_filename": self.original_filename,
            "sanitized_filename": self.sanitized_filename,
            "extension": self.extension,
            "claimed_mime": self.claimed_mime,
            "guessed_mime": self.guessed_mime,
            "magic_type": self.magic_type,
            "magic_label": self.magic_label,
            "file_size": self.file_size,
            "mime_mismatch": self.mime_mismatch,
            "signature_mismatch": self.signature_mismatch,
            "warnings": self.warnings,
            "archive_info": self.archive_info.to_dict(),
        }


def sanitize_display_filename(raw_name: str, max_length: int = 180) -> str:
    """Strip paths, control characters, and dangerous symbols for safe display/storage."""
    if not raw_name:
        return "unnamed_file"

    # Normalize both POSIX and Windows separators and keep basename only.
    cleaned = raw_name.replace("\\", "/").split("/")[-1]
    cleaned = DISALLOWED_NAME_CHARS.sub("_", cleaned).strip(" .")
    if not cleaned:
        return "unnamed_file"

    path_obj = Path(cleaned)
    stem = path_obj.stem or "file"
    suffix = path_obj.suffix.lower()

    if stem.upper() in WINDOWS_RESERVED_NAMES:
        stem = f"_{stem}"

    # Avoid double-dot tricks and enforce max total length.
    stem = stem.strip(" .") or "file"
    max_stem_len = max(1, max_length - len(suffix))
    stem = stem[:max_stem_len]
    return f"{stem}{suffix}"


def extract_extension(filename: str) -> str:
    """Extract lowercase extension without leading dot."""
    sanitized = sanitize_display_filename(filename)
    ext = Path(sanitized).suffix.lower().lstrip(".")
    return ext


def generate_server_filename() -> str:
    """Generate a cryptographically random neutral server-side filename."""
    return f"{secrets.token_hex(16)}{SAFE_STORAGE_SUFFIX}"


def is_path_within_directory(target_path: Path, base_dir: Path) -> bool:
    """Return True strictly if resolved target_path lives inside resolved base_dir."""
    try:
        resolved_target = target_path.resolve()
        resolved_base = base_dir.resolve()
        return resolved_target.is_relative_to(resolved_base)
    except (OSError, ValueError):
        return False


def _inspect_pe_header(file_path: Path) -> tuple[str, str]:
    """Inspect MZ/PE header bytes safely to distinguish EXE vs DLL without executing."""
    try:
        with file_path.open("rb") as handle:
            dos = handle.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return ("mz_unknown", "DOS/MZ Executable Header")
            pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
            # Bound offset strictly to prevent abnormal seeks on malformed files.
            if pe_offset < 64 or pe_offset > 1024 * 1024:
                return ("mz_unknown", "DOS/MZ Header (non-standard PE offset)")
            handle.seek(pe_offset)
            pe_header = handle.read(24)
            if len(pe_header) < 24 or pe_header[:4] != b"PE\x00\x00":
                return ("mz_unknown", "DOS/MZ Executable (no PE signature)")
            characteristics = struct.unpack_from("<H", pe_header, 22)[0]
            # IMAGE_FILE_DLL = 0x2000
            if characteristics & 0x2000:
                return ("pe_dll", "Windows PE Dynamic Link Library (DLL)")
            return ("pe_exe", "Windows PE Executable (EXE)")
    except OSError:
        return ("mz_unknown", "DOS/MZ Executable Header")


def _is_likely_text(sample: bytes) -> bool:
    """Heuristic check for UTF-8/ASCII/UTF-16 plain text without executing content."""
    if not sample:
        return True
    # Check UTF-16 BOM
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in sample:
        return False
    # Check UTF-8 decodability allowing a truncated multibyte tail at chunk boundary.
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError as exc:
        if exc.start >= max(0, len(sample) - 4):
            return True
    # Check proportion of printable ASCII/whitespace bytes.
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
    return (printable / len(sample)) >= 0.85


def detect_magic_type(file_path: Path) -> tuple[str, str]:
    """Identify file format from magic bytes (never trusts filename or MIME header)."""
    with file_path.open("rb") as handle:
        header = handle.read(4096)

    if header.startswith(b"MZ"):
        return _inspect_pe_header(file_path)
    if header.startswith(b"%PDF-"):
        return ("pdf", "PDF Document")
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        # Peek at ZIP central directory names safely (no extraction) to detect DOCX.
        try:
            with zipfile.ZipFile(file_path, "r") as zf:
                names = set(zf.namelist()[:100])
                if "[Content_Types].xml" in names and any(n.startswith("word/") for n in names):
                    return ("docx", "Microsoft Word Document (OOXML/DOCX)")
        except (zipfile.BadZipFile, OSError, ValueError):
            pass
        return ("zip", "ZIP Archive")
    if header.startswith(b"\x7fELF"):
        return ("elf", "Linux/Unix ELF Executable")
    if header.startswith(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"):
        return ("ole", "Microsoft OLE Compound Document (legacy DOC/XLS/MSI)")
    if header.startswith(b"Rar!\x1a\x07"):
        return ("rar", "RAR Archive")
    if header.startswith(b"7z\xbc\xaf\x27\x1c"):
        return ("7z", "7-Zip Archive")
    if header.startswith(b"\x1f\x8b"):
        return ("gzip", "GZIP Compressed Stream")
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return ("png", "PNG Image")
    if header.startswith(b"\xff\xd8\xff"):
        return ("jpeg", "JPEG Image")
    if header.startswith((b"GIF87a", b"GIF89a")):
        return ("gif", "GIF Image")
    if _is_likely_text(header):
        return ("text", "Plain Text / Script")
    return ("binary", "Unknown Binary Data")


def inspect_zip_safety(
    file_path: Path,
    max_entries: int = 200,
    max_uncompressed_bytes: int = 100 * 1024 * 1024,
    max_compression_ratio: int = 100,
    max_nested_count: int = 2,
) -> ArchiveInspection:
    """Safely inspect ZIP metadata without extracting ANY file to disk."""
    result = ArchiveInspection(is_zip=True)
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()
            result.entry_count = len(infos)

            if result.entry_count > max_entries:
                result.suspicious_flags.append(
                    f"Excessive archive entry count ({result.entry_count} > limit {max_entries})"
                )

            for info in infos[:5000]:  # Hard cap against crafted central directories
                name = info.filename
                normalized = name.replace("\\", "/")

                # Path traversal checks (Zip Slip indicators)
                if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized) or ".." in normalized.split("/"):
                    result.traversal_entries.append(sanitize_display_filename(name))

                # Encrypted entries can hide payloads from static scanners
                if info.flag_bits & 0x1:
                    result.encrypted_entries += 1

                # Track sizes and compression ratios
                comp = max(0, info.compress_size)
                uncomp = max(0, info.file_size)
                result.total_compressed_bytes += comp
                result.total_uncompressed_bytes += uncomp

                if uncomp > 1024:  # Ignore tiny files where headers skew ratio
                    ratio = uncomp / max(comp, 1)
                    if ratio > result.max_compression_ratio:
                        result.max_compression_ratio = ratio

                lower_ext = Path(normalized).suffix.lower()
                if lower_ext in NESTED_ARCHIVE_EXTENSIONS:
                    result.nested_archives.append(sanitize_display_filename(name))
                if lower_ext in {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi"}:
                    result.executable_entries.append(sanitize_display_filename(name))

            if result.total_uncompressed_bytes > max_uncompressed_bytes:
                limit_mb = max_uncompressed_bytes / (1024 * 1024)
                actual_mb = result.total_uncompressed_bytes / (1024 * 1024)
                result.suspicious_flags.append(
                    f"Uncompressed size ({actual_mb:.1f} MB) exceeds safety limit ({limit_mb:.1f} MB) — possible ZIP bomb"
                )
            if result.max_compression_ratio > max_compression_ratio:
                result.suspicious_flags.append(
                    f"Extreme compression ratio ({result.max_compression_ratio:.1f}:1 > limit {max_compression_ratio}:1) — possible ZIP bomb"
                )
            if result.traversal_entries:
                result.suspicious_flags.append(
                    f"Contains {len(result.traversal_entries)} entry path(s) with traversal patterns (Zip Slip risk)"
                )
            if len(result.nested_archives) > max_nested_count:
                result.suspicious_flags.append(
                    f"Contains {len(result.nested_archives)} nested archive(s) (limit {max_nested_count}); nesting risk"
                )
            elif result.nested_archives:
                result.suspicious_flags.append(
                    f"Contains nested archive(s): {', '.join(result.nested_archives[:3])}"
                )
            if result.encrypted_entries:
                result.suspicious_flags.append(
                    f"Contains {result.encrypted_entries} encrypted entry(ies) that static scanners cannot inspect"
                )
            if result.executable_entries:
                result.suspicious_flags.append(
                    f"Contains {len(result.executable_entries)} executable/script entry(ies)"
                )
    except zipfile.BadZipFile as exc:
        result.valid_zip = False
        result.error_message = f"Invalid or corrupted ZIP structure: {exc}"
        result.suspicious_flags.append("Archive header claims ZIP format but structure is corrupted or invalid")
    except (OSError, ValueError, RuntimeError) as exc:
        result.valid_zip = False
        result.error_message = f"Unable to inspect archive safely: {exc}"
        result.suspicious_flags.append("Archive metadata could not be safely parsed")

    return result


def validate_uploaded_file(
    file_path: Path,
    original_filename: str,
    claimed_mime: str | None,
    allowed_extensions: Iterable[str],
    max_size_bytes: int,
    max_zip_entries: int = 200,
    max_zip_uncompressed_mb: int = 100,
    max_zip_compression_ratio: int = 100,
    max_archive_nesting_depth: int = 2,
) -> ValidationResult:
    """Validate extension, size, MIME type, magic signature, and archive safety."""
    if not original_filename or not original_filename.strip():
        raise ValidationError("No file selected or filename is empty.", status_code=400)

    sanitized = sanitize_display_filename(original_filename)
    ext = extract_extension(sanitized)
    allowed_set = {e.strip().lower().lstrip(".") for e in allowed_extensions}

    if not ext or ext not in allowed_set:
        allowed_display = ", ".join(f".{e}" for e in sorted(allowed_set))
        raise ValidationError(
            f"File extension '.{ext or 'none'}' is not permitted. Allowed types: {allowed_display}.",
            status_code=400,
        )

    if not file_path.exists() or not file_path.is_file():
        raise ValidationError("Uploaded file could not be read on server.", status_code=400)

    file_size = file_path.stat().st_size
    if file_size == 0:
        raise ValidationError("Empty (0-byte) files cannot be scanned.", status_code=400)
    if file_size > max_size_bytes:
        limit_mb = max_size_bytes / (1024 * 1024)
        raise ValidationError(
            f"File exceeds the maximum allowed size of {limit_mb:.0f} MB.",
            status_code=413,
        )

    normalized_claimed_mime = (claimed_mime or "application/octet-stream").split(";")[0].strip().lower()
    guessed_mime = mimetypes.guess_type(sanitized)[0] or "application/octet-stream"
    magic_type, magic_label = detect_magic_type(file_path)

    warnings: list[str] = []

    # MIME validation (browser-supplied MIME type is untrusted and verified against allowlist)
    allowed_mimes = ALLOWED_MIME_MAP.get(ext, {"application/octet-stream"})
    mime_mismatch = normalized_claimed_mime not in allowed_mimes
    if mime_mismatch:
        warnings.append(
            f"Reported MIME type '{normalized_claimed_mime}' does not match expected types for '.{ext}'."
        )

    # Magic signature validation (catches disguised executables / extension spoofing)
    expected_magics = EXPECTED_MAGIC_BY_EXT.get(ext, set())
    signature_mismatch = bool(expected_magics and magic_type not in expected_magics)
    if signature_mismatch:
        warnings.append(
            f"File signature mismatch (possible spoofing): extension is '.{ext}', "
            f"but content signature is '{magic_label}' ({magic_type})."
        )

    # Safe read-only inspection for ZIP and DOCX (OOXML is a ZIP container)
    archive_info = ArchiveInspection(is_zip=False)
    if ext in {"zip", "docx"} or magic_type in {"zip", "docx"}:
        archive_info = inspect_zip_safety(
            file_path=file_path,
            max_entries=max_zip_entries,
            max_uncompressed_bytes=max_zip_uncompressed_mb * 1024 * 1024,
            max_compression_ratio=max_zip_compression_ratio,
            max_nested_count=max_archive_nesting_depth,
        )
        # Do not treat normal DOCX OOXML folders as suspicious executable/nested warnings
        if ext == "docx" and magic_type == "docx":
            archive_info.suspicious_flags = [
                flag for flag in archive_info.suspicious_flags
                if "executable/script" not in flag or archive_info.executable_entries
            ]
        warnings.extend(archive_info.suspicious_flags)

    return ValidationResult(
        original_filename=original_filename[:255],
        sanitized_filename=sanitized,
        extension=ext,
        claimed_mime=normalized_claimed_mime,
        guessed_mime=guessed_mime,
        magic_type=magic_type,
        magic_label=magic_label,
        file_size=file_size,
        mime_mismatch=mime_mismatch,
        signature_mismatch=signature_mismatch,
        warnings=warnings,
        archive_info=archive_info,
    )
