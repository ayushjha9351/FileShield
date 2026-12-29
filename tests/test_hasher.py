"""Unit tests for cryptographic hashing and Shannon entropy."""

from __future__ import annotations

import hashlib
from pathlib import Path

from scanner.hasher import (
    calculate_shannon_entropy,
    compute_hashes,
    extract_file_metadata,
    format_file_size,
)


def test_compute_hashes_matches_hashlib(tmp_path: Path) -> None:
    payload = b"FileShield test payload 12345"
    target = tmp_path / "sample.scanbin"
    target.write_bytes(payload)

    sha256, sha1, md5, size = compute_hashes(target)
    assert sha256 == hashlib.sha256(payload).hexdigest()
    assert sha1 == hashlib.sha1(payload).hexdigest()
    assert md5 == hashlib.md5(payload).hexdigest()
    assert size == len(payload)


def test_entropy_distinguishes_uniform_and_random_data(tmp_path: Path) -> None:
    low_file = tmp_path / "low.scanbin"
    low_file.write_bytes(b"A" * 4096)
    assert calculate_shannon_entropy(low_file) == 0.0

    high_file = tmp_path / "high.scanbin"
    high_file.write_bytes(bytes(range(256)) * 16)
    ent = calculate_shannon_entropy(high_file)
    assert ent > 7.9

    meta_txt = extract_file_metadata(high_file, extension="txt")
    assert meta_txt.high_entropy is True

    meta_zip = extract_file_metadata(high_file, extension="zip")
    assert meta_zip.high_entropy is False


def test_format_file_size() -> None:
    assert format_file_size(0) == "0 B"
    assert format_file_size(512) == "512 B"
    assert format_file_size(1024) == "1.00 KB"
    assert format_file_size(1024 * 1024 * 2) == "2.00 MB"
