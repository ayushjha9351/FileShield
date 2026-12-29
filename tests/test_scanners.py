"""Unit tests for ClamAV, YARA, and VirusTotal scanner integrations."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from scanner import clamav_scanner, virustotal, yara_scanner

RULES_DIR = Path(__file__).resolve().parent.parent / "scanner" / "rules"


def test_clamav_missing_executable_handled_gracefully(tmp_path: Path) -> None:
    sample = tmp_path / "f.scanbin"
    sample.write_bytes(b"hello")
    with patch.object(clamav_scanner, "resolve_clamscan_path", return_value=None):
        res = clamav_scanner.scan_with_clamav(sample)
    assert res.available is False
    assert res.status == "unavailable"


def test_clamav_clean_infected_timeout_and_uses_no_shell(tmp_path: Path) -> None:
    sample = tmp_path / "f.scanbin"
    sample.write_bytes(b"hello")
    fake_exe = tmp_path / "clamscan.exe"
    fake_exe.write_bytes(b"")

    with patch.object(clamav_scanner, "resolve_clamscan_path", return_value=fake_exe):
        # Clean (exit 0)
        with patch("scanner.clamav_scanner.subprocess.run") as mock_run:
            mock_run.return_value = SimpleNamespace(returncode=0, stdout=f"{sample}: OK\n", stderr="")
            clean_res = clamav_scanner.scan_with_clamav(sample)
            assert clean_res.status == "clean"
            assert mock_run.call_args.kwargs.get("shell") is False
            assert isinstance(mock_run.call_args.args[0], list)

        # Infected (exit 1)
        with patch("scanner.clamav_scanner.subprocess.run") as mock_run:
            mock_run.return_value = SimpleNamespace(
                returncode=1,
                stdout=f"{sample}: Win.Test.EICAR_HDB-1 FOUND\n",
                stderr="",
            )
            inf_res = clamav_scanner.scan_with_clamav(sample)
            assert inf_res.status == "infected"
            assert inf_res.signatures == ["Win.Test.EICAR_HDB-1"]

        # Error (exit 2)
        with patch("scanner.clamav_scanner.subprocess.run") as mock_run:
            mock_run.return_value = SimpleNamespace(returncode=2, stdout="", stderr="ERROR: Can't open DB")
            err_res = clamav_scanner.scan_with_clamav(sample)
            assert err_res.status == "error"

        # Timeout
        with patch(
            "scanner.clamav_scanner.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="clamscan", timeout=5),
        ):
            to_res = clamav_scanner.scan_with_clamav(sample, timeout_seconds=5)
            assert to_res.status == "timeout"


def test_yara_rules_compile_and_match_heuristic_script(tmp_path: Path) -> None:
    sample = tmp_path / "script.scanbin"
    sample.write_text(
        "// inert educational pattern\nconst x = ['eval(', 'atob(', 'WScript.Shell'];\n",
        encoding="utf-8",
    )
    res = yara_scanner.scan_with_yara(sample, RULES_DIR)
    if not yara_scanner.YARA_AVAILABLE:
        assert res.status == "unavailable"
        return

    assert res.available is True
    assert res.status == "matched"
    matched_rules = {m.rule for m in res.matches}
    assert "Heuristic_Obfuscated_JavaScript_Loader" in matched_rules
    assert all(m.heuristic for m in res.matches)


def test_yara_eicar_split_hex_rule_matches_in_memory() -> None:
    if not yara_scanner.YARA_AVAILABLE:
        return
    import yara

    rule_path = RULES_DIR / "eicar_educational.yar"
    compiled = yara.compile(filepath=str(rule_path))
    dollar = chr(36)
    # Construct in memory only (never written to disk)
    eicar_bytes = (
        "X5O!P%@AP[" + "4\\PZX54(P^)" + "7CC)7}" + dollar + "EICAR-"
        + "STANDARD-" + "ANTIVIRUS-" + "TEST-FILE!" + dollar + "H+H*"
    ).encode("ascii")
    matches = compiled.match(data=eicar_bytes)
    assert any(m.rule == "EICAR_Standard_Test_File" for m in matches)
    assert compiled.match(data=b"completely harmless text") == []


def test_virustotal_hash_lookup_only_and_opt_in() -> None:
    fake_hash = "a" * 64

    # Skipped when not requested
    skipped = virustotal.lookup_hash_virustotal(fake_hash, api_key="secret", requested=False)
    assert skipped.status == "skipped"

    # Not configured
    not_cfg = virustotal.lookup_hash_virustotal(fake_hash, api_key="", requested=True)
    assert not_cfg.status == "not_configured"

    if not virustotal.REQUESTS_AVAILABLE:
        return

    # Mock GET response — ensure only GET /files/{hash} is ever called
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 5, "suspicious": 1, "undetected": 50, "harmless": 10},
                "reputation": -10,
                "meaningful_name": "sample.bin",
            }
        }
    }
    with patch("scanner.virustotal.requests.get", return_value=mock_resp) as mock_get:
        found = virustotal.lookup_hash_virustotal(fake_hash, api_key="dummy-key", requested=True)
        assert found.status == "found"
        assert found.malicious == 5
        assert found.total_engines == 66
        called_url = mock_get.call_args.args[0]
        assert called_url.endswith(f"/files/{fake_hash}")
        assert mock_get.call_args.kwargs["headers"]["x-apikey"] == "dummy-key"

    # 404 Not Found
    mock_404 = MagicMock(status_code=404)
    with patch("scanner.virustotal.requests.get", return_value=mock_404):
        nf = virustotal.lookup_hash_virustotal(fake_hash, api_key="dummy-key", requested=True)
        assert nf.status == "not_found"

    # 429 Rate limit
    mock_429 = MagicMock(status_code=429)
    with patch("scanner.virustotal.requests.get", return_value=mock_429):
        rl = virustotal.lookup_hash_virustotal(fake_hash, api_key="dummy-key", requested=True)
        assert rl.status == "rate_limited"
