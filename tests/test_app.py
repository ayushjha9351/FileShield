"""Integration tests for Flask routes, CSRF protection, upload cleanup, and security headers."""

from __future__ import annotations

import io
import re
from pathlib import Path

import pytest

from app import create_app
from config import Config


def _make_test_config(tmp_path: Path):
    class TestConfig(Config):
        TESTING = True
        SECRET_KEY = "test-secret-key-not-for-production"
        UPLOAD_FOLDER = tmp_path / "uploads"
        REPORTS_FOLDER = tmp_path / "reports"
        DATABASE_DIR = tmp_path / "database"
        DATABASE_PATH = tmp_path / "database" / "fileshield_test.db"
        LOG_FILE = tmp_path / "database" / "test.log"
        DELETE_UPLOADS_AFTER_SCAN = True
        VIRUSTOTAL_API_KEY = ""
        CLAMAV_PATH = "__nonexistent_clamscan_for_test__"

    return TestConfig


def _extract_csrf(html: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)">', html)
    assert match, "CSRF meta token missing from page"
    return match.group(1)


@pytest.fixture
def client_and_cfg(tmp_path: Path):
    cfg = _make_test_config(tmp_path)
    app = create_app(cfg)
    with app.test_client() as client:
        yield client, cfg


def test_dashboard_and_security_headers(client_and_cfg) -> None:
    client, _ = client_and_cfg
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"FileShield" in resp.data
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    assert "script-src 'self'" in resp.headers.get("Content-Security-Policy", "")


def test_csrf_required_on_api_scan(client_and_cfg) -> None:
    client, _ = client_and_cfg
    resp = client.post(
        "/api/scan",
        data={"file": (io.BytesIO(b"hello"), "hello.txt")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400


def test_upload_scan_cleans_up_temp_file_and_creates_report(client_and_cfg) -> None:
    client, cfg = client_and_cfg
    home = client.get("/")
    csrf = _extract_csrf(home.get_data(as_text=True))

    resp = client.post(
        "/api/scan",
        headers={"X-CSRF-Token": csrf, "X-Requested-With": "XMLHttpRequest"},
        data={"file": (io.BytesIO(b"Hello harmless cybersecurity lab!"), "notes.txt")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["filename"] == "notes.txt"
    assert len(data["sha256"]) == 64

    # Verify temporary upload files were completely deleted after scanning
    leftover = list(cfg.UPLOAD_FOLDER.rglob("*"))
    assert leftover == []

    # Verify report page renders cleanly
    report_resp = client.get(data["report_url"])
    assert report_resp.status_code == 200
    assert b"Explainable Risk Score Breakdown" in report_resp.data

    # Verify history and engines pages render cleanly
    assert client.get("/history").status_code == 200
    assert client.get("/engines").status_code == 200


def test_demo_mode_spoofed_header_detected(client_and_cfg) -> None:
    client, _ = client_and_cfg
    home = client.get("/")
    csrf = _extract_csrf(home.get_data(as_text=True))

    resp = client.post(
        "/api/demo/spoofed_extension",
        headers={"X-CSRF-Token": csrf, "X-Requested-With": "XMLHttpRequest"},
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["verdict"] == "SUSPICIOUS"
    assert body["risk_score"] >= 35


def test_disallowed_extension_rejected_via_api(client_and_cfg) -> None:
    client, _ = client_and_cfg
    home = client.get("/")
    csrf = _extract_csrf(home.get_data(as_text=True))

    resp = client.post(
        "/api/scan",
        headers={"X-CSRF-Token": csrf, "X-Requested-With": "XMLHttpRequest"},
        data={"file": (io.BytesIO(b"echo test"), "script.bat")},
        content_type="multipart/form-data",
    )
    assert resp.status_code == 400
    assert "not permitted" in resp.get_json()["error"].lower()


def test_invalid_scan_id_returns_404(client_and_cfg) -> None:
    client, _ = client_and_cfg
    assert client.get("/scans/../../etc/passwd").status_code == 404
    assert client.get("/scans/not-a-valid-id").status_code == 404
