"""FileShield — Local-Only Malware Detection Web Application.

SECURITY NOTES:
- Binds strictly to 127.0.0.1 (localhost only) by default and refuses non-loopback hosts.
- Never executes, renders, opens, or extracts uploaded files.
- Stores temporary uploads outside static/ and deletes them after scanning by default.
- Never exposes API keys or secrets to frontend templates or client responses.
"""

from __future__ import annotations

import logging
import re
import secrets
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge

from config import Config
from scanner.clamav_scanner import get_clamav_status
from scanner.db import ScanDatabase
from scanner.demo_samples import build_demo_sample_bytes, list_demo_samples
from scanner.hasher import format_file_size
from scanner.orchestrator import run_file_scan
from scanner.pdf_report import REPORTLAB_AVAILABLE, generate_pdf_report
from scanner.validators import ValidationError, is_path_within_directory
from scanner.virustotal import get_virustotal_status
from scanner.yara_scanner import get_yara_status, list_yara_rule_files

SCAN_ID_RE = re.compile(r"^[a-fA-F0-9]{12,48}$")


def _configure_logging(app: Flask, cfg: type) -> None:
    """Attach rotating file logger + console logger with safe formatting."""
    log_level = getattr(logging, cfg.LOG_LEVEL, logging.INFO)
    cfg.DATABASE_DIR.mkdir(parents=True, exist_ok=True)
    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if not any(isinstance(h, RotatingFileHandler) for h in app.logger.handlers):
        try:
            file_handler = RotatingFileHandler(
                cfg.LOG_FILE,
                maxBytes=2 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            file_handler.setFormatter(formatter)
            file_handler.setLevel(log_level)
            app.logger.addHandler(file_handler)
        except OSError:
            stream_handler = logging.StreamHandler()
            stream_handler.setFormatter(formatter)
            stream_handler.setLevel(log_level)
            app.logger.addHandler(stream_handler)

    root_logger = logging.getLogger("scanner")
    root_logger.setLevel(log_level)
    if app.logger.handlers and not root_logger.handlers:
        root_logger.addHandler(app.logger.handlers[0])

    app.logger.setLevel(log_level)


def _get_or_create_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _validate_csrf() -> bool:
    expected = session.get("csrf_token")
    provided = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    if not expected or not provided:
        return False
    return secrets.compare_digest(str(expected), str(provided))


def _format_timestamp(iso_str: str | None) -> str:
    if not iso_str:
        return "—"
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return str(iso_str)[:19]


def _engine_statuses(cfg: type) -> dict[str, Any]:
    return {
        "clamav": get_clamav_status(cfg.CLAMAV_PATH, timeout_seconds=5),
        "yara": get_yara_status(cfg.YARA_RULES_DIR),
        "virustotal": get_virustotal_status(cfg.VIRUSTOTAL_API_KEY),
        "pdf": {
            "available": REPORTLAB_AVAILABLE,
            "status": "ready" if REPORTLAB_AVAILABLE else "unavailable",
            "message": (
                "ReportLab PDF report generator is ready."
                if REPORTLAB_AVAILABLE
                else "Install `reportlab` to enable downloadable PDF reports."
            ),
        },
    }


def _wants_json() -> bool:
    return (
        request.path.startswith("/api/")
        or request.headers.get("X-Requested-With") == "XMLHttpRequest"
        or "application/json" in request.headers.get("Accept", "")
    )


def create_app(config_class: type = Config) -> Flask:
    """Application factory for FileShield."""
    config_class.ensure_directories()

    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.from_object(config_class)
    # Also enforce Flask config values directly
    app.config["MAX_CONTENT_LENGTH"] = config_class.MAX_CONTENT_LENGTH
    app.config["SECRET_KEY"] = config_class.SECRET_KEY

    _configure_logging(app, config_class)
    db = ScanDatabase(config_class.DATABASE_PATH)
    app.extensions["fileshield_db"] = db
    app.extensions["fileshield_config"] = config_class

    # Template helpers / filters
    app.jinja_env.filters["filesize"] = format_file_size
    app.jinja_env.filters["fmt_ts"] = _format_timestamp

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "app_name": config_class.APP_NAME,
            "app_version": config_class.APP_VERSION,
            "csrf_token": _get_or_create_csrf_token(),
            "allowed_extensions": sorted(config_class.ALLOWED_EXTENSIONS),
            "max_upload_size_mb": config_class.MAX_UPLOAD_SIZE_MB,
            "vt_configured": bool(config_class.VIRUSTOTAL_API_KEY),
            "nav_engines": {
                "clamav": get_clamav_status(config_class.CLAMAV_PATH, timeout_seconds=2)["available"],
                "yara": get_yara_status(config_class.YARA_RULES_DIR)["status"] == "ready",
                "vt": bool(config_class.VIRUSTOTAL_API_KEY),
            },
            "host_binding": config_class.HOST,
            "is_vercel": bool(getattr(config_class, "IS_VERCEL", False)),
        }

    @app.after_request
    def apply_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if request.path.startswith("/api/") or request.path.endswith("/pdf"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
        return response

    # ------------------------------------------------------------------
    # Error handlers
    # ------------------------------------------------------------------
    @app.errorhandler(RequestEntityTooLarge)
    def handle_too_large(_err):
        msg = f"Upload exceeds the maximum allowed size of {config_class.MAX_UPLOAD_SIZE_MB} MB."
        if _wants_json():
            return jsonify({"error": msg}), 413
        return render_template("error.html", code=413, title="File Too Large", message=msg), 413

    @app.errorhandler(404)
    def handle_not_found(_err):
        msg = "The requested page or scan report could not be found."
        if _wants_json():
            return jsonify({"error": msg}), 404
        return render_template("error.html", code=404, title="Not Found", message=msg), 404

    @app.errorhandler(400)
    def handle_bad_request(err):
        msg = getattr(err, "description", "Bad request.")
        if _wants_json():
            return jsonify({"error": msg}), 400
        return render_template("error.html", code=400, title="Bad Request", message=msg), 400

    @app.errorhandler(500)
    def handle_server_error(err):
        app.logger.exception("Unhandled server error: %s", err)
        msg = "An internal server error occurred. Check database/fileshield.log for details."
        if _wants_json():
            return jsonify({"error": msg}), 500
        return render_template("error.html", code=500, title="Server Error", message=msg), 500

    # ------------------------------------------------------------------
    # Page routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        stats = db.get_statistics()
        recent_scans, _ = db.list_scans(limit=8, offset=0)
        engines = _engine_statuses(config_class)
        demo_samples = list_demo_samples()
        return render_template(
            "index.html",
            stats=stats,
            recent_scans=recent_scans,
            engines=engines,
            demo_samples=demo_samples,
        )

    @app.route("/history")
    def history():
        verdict = request.args.get("verdict", "").strip().upper()
        search = request.args.get("q", "").strip()[:120]
        try:
            page = max(1, int(request.args.get("page", "1")))
        except ValueError:
            page = 1
        per_page = 15
        offset = (page - 1) * per_page

        scans, total = db.list_scans(
            limit=per_page,
            offset=offset,
            verdict=verdict if verdict else None,
            search=search if search else None,
        )
        total_pages = max(1, (total + per_page - 1) // per_page)
        stats = db.get_statistics()
        return render_template(
            "history.html",
            scans=scans,
            total=total,
            page=page,
            total_pages=total_pages,
            verdict_filter=verdict,
            search_query=search,
            stats=stats,
        )

    @app.route("/scans/<scan_id>")
    def scan_report(scan_id: str):
        if not SCAN_ID_RE.match(scan_id):
            abort(404)
        scan = db.get_scan(scan_id)
        if not scan:
            abort(404)
        return render_template(
            "report.html",
            scan=scan,
            pdf_available=REPORTLAB_AVAILABLE,
        )

    @app.route("/scans/<scan_id>/pdf")
    def download_pdf(scan_id: str):
        if not SCAN_ID_RE.match(scan_id):
            abort(404)
        scan = db.get_scan(scan_id)
        if not scan:
            abort(404)

        try:
            pdf_path = generate_pdf_report(scan, config_class.REPORTS_FOLDER)
        except RuntimeError as exc:
            flash(str(exc), "error")
            return redirect(url_for("scan_report", scan_id=scan_id))
        except ValueError:
            abort(400)

        if not is_path_within_directory(pdf_path, config_class.REPORTS_FOLDER):
            abort(403)

        db.update_pdf_filename(scan_id, pdf_path.name)
        return send_file(
            str(pdf_path),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"FileShield_Report_{scan_id}.pdf",
        )

    @app.route("/scans/<scan_id>/delete", methods=["POST"])
    def delete_scan_route(scan_id: str):
        if not _validate_csrf():
            abort(400, description="Invalid or missing CSRF token.")
        if not SCAN_ID_RE.match(scan_id):
            abort(404)
        deleted = db.delete_scan(scan_id)
        if not deleted:
            abort(404)

        pdf_name = deleted.get("pdf_filename")
        if pdf_name:
            candidate = (Path(config_class.REPORTS_FOLDER) / Path(pdf_name).name).resolve()
            if is_path_within_directory(candidate, config_class.REPORTS_FOLDER) and candidate.is_file():
                try:
                    candidate.unlink()
                except OSError:
                    app.logger.warning("Could not delete report file %s", candidate.name)

        flash(f"Scan record for '{deleted['sanitized_filename']}' deleted.", "success")
        next_target = request.form.get("next", "history")
        if next_target == "index":
            return redirect(url_for("index"))
        return redirect(url_for("history"))

    @app.route("/engines")
    def engines_page():
        engines = _engine_statuses(config_class)
        rule_files = []
        for path in list_yara_rule_files(config_class.YARA_RULES_DIR):
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                content = "Unable to read rule file."
            rule_files.append({"name": path.name, "content": content[:8000]})

        return render_template(
            "engines.html",
            engines=engines,
            rule_files=rule_files,
            demo_samples=list_demo_samples(),
            config_summary={
                "host": config_class.HOST,
                "port": config_class.PORT,
                "max_upload_size_mb": config_class.MAX_UPLOAD_SIZE_MB,
                "allowed_extensions": sorted(config_class.ALLOWED_EXTENSIONS),
                "max_zip_entries": config_class.MAX_ZIP_ENTRIES,
                "max_zip_uncompressed_mb": config_class.MAX_ZIP_UNCOMPRESSED_MB,
                "max_zip_compression_ratio": config_class.MAX_ZIP_COMPRESSION_RATIO,
                "clamav_timeout": config_class.CLAMAV_TIMEOUT_SECONDS,
                "yara_timeout": config_class.YARA_TIMEOUT_SECONDS,
                "delete_after_scan": config_class.DELETE_UPLOADS_AFTER_SCAN,
            },
        )

    # ------------------------------------------------------------------
    # JSON API routes (used by drag-and-drop dashboard JS)
    # ------------------------------------------------------------------
    @app.route("/api/scan", methods=["POST"])
    def api_scan():
        if not _validate_csrf():
            return jsonify({"error": "Security validation failed (invalid CSRF token). Refresh the page and retry."}), 400

        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            return jsonify({"error": "Please select a file to scan."}), 400

        enable_vt = request.form.get("enable_virustotal", "").lower() in {"1", "true", "on", "yes"}

        try:
            record = run_file_scan(
                source_stream_or_bytes=uploaded,
                original_filename=uploaded.filename,
                claimed_mime=uploaded.mimetype,
                config=config_class,
                db=db,
                enable_virustotal=enable_vt,
                is_demo=False,
            )
        except ValidationError as exc:
            return jsonify({"error": exc.message}), exc.status_code
        except Exception as exc:
            app.logger.exception("Unexpected scan error: %s", exc)
            return jsonify({"error": "Unexpected error while scanning file. See server logs."}), 500

        return jsonify(
            {
                "scan_id": record["id"],
                "verdict": record["verdict"],
                "risk_score": record["risk_score"],
                "risk_level": record["risk_level"],
                "filename": record["sanitized_filename"],
                "sha256": record["sha256"],
                "primary_engine": record["primary_engine"],
                "matched_rules_summary": record["matched_rules_summary"],
                "summary": record["summary"],
                "report_url": url_for("scan_report", scan_id=record["id"]),
                "pdf_url": url_for("download_pdf", scan_id=record["id"]),
                "stats": db.get_statistics(),
            }
        ), 200

    @app.route("/api/demo/<sample_id>", methods=["POST"])
    def api_demo_scan(sample_id: str):
        if not _validate_csrf():
            return jsonify({"error": "Security validation failed (invalid CSRF token)."}), 400
        try:
            sample, payload = build_demo_sample_bytes(sample_id)
        except KeyError:
            return jsonify({"error": f"Unknown demo sample '{sample_id}'."}), 404

        try:
            record = run_file_scan(
                source_stream_or_bytes=payload,
                original_filename=sample.filename,
                claimed_mime=sample.mime_type,
                config=config_class,
                db=db,
                enable_virustotal=False,  # Demo mode stays 100% local
                is_demo=True,
            )
        except ValidationError as exc:
            return jsonify({"error": exc.message}), exc.status_code

        return jsonify(
            {
                "scan_id": record["id"],
                "verdict": record["verdict"],
                "risk_score": record["risk_score"],
                "risk_level": record["risk_level"],
                "filename": record["sanitized_filename"],
                "sha256": record["sha256"],
                "primary_engine": record["primary_engine"],
                "matched_rules_summary": record["matched_rules_summary"],
                "summary": record["summary"],
                "report_url": url_for("scan_report", scan_id=record["id"]),
                "pdf_url": url_for("download_pdf", scan_id=record["id"]),
                "stats": db.get_statistics(),
            }
        ), 200

    @app.route("/api/stats")
    def api_stats():
        return jsonify(db.get_statistics())

    @app.route("/api/engines")
    def api_engines():
        return jsonify(_engine_statuses(config_class))

    return app


app = create_app()


if __name__ == "__main__":
    # SECURITY: Strictly bind to localhost loopback only.
    bind_host = Config.HOST if Config.HOST in {"127.0.0.1", "localhost", "::1"} else "127.0.0.1"
    app.logger.info("Starting FileShield locally on http://%s:%d (debug=%s)", bind_host, Config.PORT, Config.DEBUG)
    app.run(host=bind_host, port=Config.PORT, debug=Config.DEBUG, use_reloader=False)
