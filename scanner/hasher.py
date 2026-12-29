"""Cryptographic hashing, entropy calculation, and static file metadata extraction."""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

CHUNK_SIZE = 65536


@dataclass
class FileMetadata:
    """Static cryptographic and statistical metadata for a scanned file."""

    sha256: str
    sha1: str
    md5: str
    file_size: int
    entropy: float
    high_entropy: bool
    entropy_note: str
    collected_at: str

    def to_dict(self) -> dict:
        return {
            "sha256": self.sha256,
            "sha1": self.sha1,
            "md5": self.md5,
            "file_size": self.file_size,
            "entropy": round(self.entropy, 3),
            "high_entropy": self.high_entropy,
            "entropy_note": self.entropy_note,
            "collected_at": self.collected_at,
        }


def compute_hashes(file_path: Path) -> tuple[str, str, str, int]:
    """Stream file in chunks to calculate SHA-256, SHA-1, MD5, and total byte size."""
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()  # Informational legacy hash only; never used for security checks
    md5 = hashlib.md5()    # Informational legacy hash only; never used for security checks
    total_bytes = 0

    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
            total_bytes += len(chunk)

    return sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest(), total_bytes


def calculate_shannon_entropy(file_path: Path, max_sample_bytes: int = 2 * 1024 * 1024) -> float:
    """Compute Shannon entropy (0.0 to 8.0 bits/byte) over up to the first 2 MB of a file."""
    counts: Counter[int] = Counter()
    total = 0

    with file_path.open("rb") as handle:
        while total < max_sample_bytes:
            to_read = min(CHUNK_SIZE, max_sample_bytes - total)
            chunk = handle.read(to_read)
            if not chunk:
                break
            counts.update(chunk)
            total += len(chunk)

    if total == 0:
        return 0.0

    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return min(8.0, max(0.0, entropy))


def extract_file_metadata(file_path: Path, extension: str = "") -> FileMetadata:
    """Compute hashes, size, Shannon entropy, and informational entropy interpretation."""
    sha256, sha1, md5, size = compute_hashes(file_path)
    entropy = calculate_shannon_entropy(file_path)

    # Compressed container formats (ZIP/DOCX/PDF) naturally exhibit high entropy.
    compressed_exts = {"zip", "docx", "pdf"}
    ext = extension.lower().lstrip(".")
    if ext in compressed_exts:
        high_entropy = False
        note = "High entropy is common for compressed/container formats and is not suspicious by itself."
    elif entropy >= 7.2 and size >= 256:
        high_entropy = True
        note = "Elevated entropy (≥7.2 bits/byte) may indicate packing, obfuscation, or encryption."
    elif entropy >= 6.5:
        high_entropy = False
        note = "Moderately high entropy; typical of dense scripts, resources, or mixed binary data."
    else:
        high_entropy = False
        note = "Normal entropy range consistent with uncompressed text or standard binaries."

    return FileMetadata(
        sha256=sha256,
        sha1=sha1,
        md5=md5,
        file_size=size,
        entropy=entropy,
        high_entropy=high_entropy,
        entropy_note=note,
        collected_at=datetime.now(timezone.utc).isoformat(),
    )


def format_file_size(num_bytes: int) -> str:
    """Format byte count into human-readable string."""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{size:.2f} GB"
