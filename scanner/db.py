"""SQLite persistence layer for FileShield scan history and engine findings.

Uses strictly parameterized SQL queries to prevent SQL injection.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    original_filename TEXT NOT NULL,
    sanitized_filename TEXT NOT NULL,
    extension TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    claimed_mime TEXT NOT NULL,
    guessed_mime TEXT NOT NULL,
    magic_type TEXT NOT NULL,
    magic_label TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    sha1 TEXT NOT NULL,
    md5 TEXT NOT NULL,
    entropy REAL NOT NULL,
    verdict TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    summary TEXT NOT NULL,
    primary_engine TEXT NOT NULL,
    matched_rules_summary TEXT NOT NULL,
    scan_duration_ms INTEGER NOT NULL,
    is_demo INTEGER NOT NULL DEFAULT 0,
    vt_requested INTEGER NOT NULL DEFAULT 0,
    pdf_filename TEXT,
    created_at TEXT NOT NULL,
    details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_verdict ON scans(verdict);
CREATE INDEX IF NOT EXISTS idx_scans_sha256 ON scans(sha256);
"""


class ScanDatabase:
    """Thread-safe per-operation SQLite database wrapper."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def save_scan(self, record: dict[str, Any]) -> None:
        details_json = json.dumps(record.get("details", {}), ensure_ascii=False)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, original_filename, sanitized_filename, extension, file_size,
                    claimed_mime, guessed_mime, magic_type, magic_label,
                    sha256, sha1, md5, entropy, verdict, risk_score, risk_level,
                    summary, primary_engine, matched_rules_summary, scan_duration_ms,
                    is_demo, vt_requested, pdf_filename, created_at, details_json
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?, ?, ?
                )
                """,
                (
                    record["id"],
                    record["original_filename"],
                    record["sanitized_filename"],
                    record["extension"],
                    int(record["file_size"]),
                    record["claimed_mime"],
                    record["guessed_mime"],
                    record["magic_type"],
                    record["magic_label"],
                    record["sha256"],
                    record["sha1"],
                    record["md5"],
                    float(record["entropy"]),
                    record["verdict"],
                    int(record["risk_score"]),
                    record["risk_level"],
                    record["summary"],
                    record["primary_engine"],
                    record["matched_rules_summary"],
                    int(record["scan_duration_ms"]),
                    1 if record.get("is_demo") else 0,
                    1 if record.get("vt_requested") else 0,
                    record.get("pdf_filename"),
                    record["created_at"],
                    details_json,
                ),
            )

    def update_pdf_filename(self, scan_id: str, pdf_filename: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE scans SET pdf_filename = ? WHERE id = ?",
                (pdf_filename, scan_id),
            )

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scans WHERE id = ?",
                (scan_id,),
            ).fetchone()
        if not row:
            return None
        return self._row_to_dict(row)

    def list_scans(
        self,
        limit: int = 25,
        offset: int = 0,
        verdict: str | None = None,
        search: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        clauses: list[str] = []
        params: list[Any] = []

        if verdict and verdict.upper() in {"CLEAN", "SUSPICIOUS", "MALICIOUS", "SCAN ERROR"}:
            clauses.append("verdict = ?")
            params.append(verdict.upper())

        if search and search.strip():
            term = f"%{search.strip()}%"
            clauses.append(
                "(sanitized_filename LIKE ? OR sha256 LIKE ? OR matched_rules_summary LIKE ? OR primary_engine LIKE ?)"
            )
            params.extend([term, term, term, term])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self._connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM scans {where_sql}",
                params,
            ).fetchone()["cnt"]

            rows = conn.execute(
                f"SELECT * FROM scans {where_sql} ORDER BY created_at DESC LIMIT ? OFFSET ?",
                [*params, int(limit), int(offset)],
            ).fetchall()

        return [self._row_to_dict(row) for row in rows], int(total)

    def delete_scan(self, scan_id: str) -> dict[str, Any] | None:
        existing = self.get_scan(scan_id)
        if not existing:
            return None
        with self._connect() as conn:
            conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return existing

    def get_statistics(self) -> dict[str, Any]:
        with self._connect() as conn:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_scans,
                    SUM(CASE WHEN verdict = 'CLEAN' THEN 1 ELSE 0 END) AS clean_count,
                    SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_count,
                    SUM(CASE WHEN verdict = 'MALICIOUS' THEN 1 ELSE 0 END) AS malicious_count,
                    SUM(CASE WHEN verdict = 'SCAN ERROR' THEN 1 ELSE 0 END) AS error_count,
                    AVG(risk_score) AS avg_risk_score,
                    AVG(scan_duration_ms) AS avg_duration_ms
                FROM scans
                """
            ).fetchone()

            ext_rows = conn.execute(
                """
                SELECT extension, COUNT(*) AS cnt
                FROM scans
                GROUP BY extension
                ORDER BY cnt DESC
                LIMIT 6
                """
            ).fetchall()

        return {
            "total_scans": int(totals["total_scans"] or 0),
            "clean_count": int(totals["clean_count"] or 0),
            "suspicious_count": int(totals["suspicious_count"] or 0),
            "malicious_count": int(totals["malicious_count"] or 0),
            "error_count": int(totals["error_count"] or 0),
            "avg_risk_score": round(float(totals["avg_risk_score"] or 0.0), 1),
            "avg_duration_ms": int(round(float(totals["avg_duration_ms"] or 0.0))),
            "top_extensions": [{"extension": r["extension"], "count": int(r["cnt"])} for r in ext_rows],
        }

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["is_demo"] = bool(data.get("is_demo"))
        data["vt_requested"] = bool(data.get("vt_requested"))
        try:
            data["details"] = json.loads(data.get("details_json") or "{}")
        except json.JSONDecodeError:
            data["details"] = {}
        return data
