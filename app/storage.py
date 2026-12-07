from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
import time
from pathlib import Path
from typing import Any


_configured_db_path = os.getenv("DATABASE_PATH", "")
# Vercel Functions have a read-only deployment filesystem; only /tmp is writable.
# SQLite in /tmp is suitable for a demo, but is ephemeral and not shared across instances.
DB_PATH = (
    _configured_db_path if _configured_db_path.startswith("/tmp/")
    else "/tmp/codewhy.sqlite3"
) if os.getenv("VERCEL") else (_configured_db_path or "./data/codewhy.sqlite3")

@contextmanager
def _db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_storage_db() -> None:
    with _db() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS audit_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          github_id INTEGER,
          login TEXT NOT NULL,
          action TEXT NOT NULL,
          resource TEXT NOT NULL DEFAULT '',
          detail TEXT NOT NULL DEFAULT '',
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS audit_created_idx ON audit_events(created_at);
        CREATE TABLE IF NOT EXISTS security_scans (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          repo_id TEXT NOT NULL,
          user_id INTEGER,
          created_at INTEGER NOT NULL,
          summary_json TEXT NOT NULL,
          findings_json TEXT NOT NULL,
          delta_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS security_scans_repo_idx ON security_scans(repo_id, created_at);
        CREATE TABLE IF NOT EXISTS sentinel_investigations (
          id TEXT PRIMARY KEY,
          repo_id TEXT NOT NULL,
          user_id INTEGER,
          question TEXT NOT NULL,
          original_transcript TEXT DEFAULT '',
          language_code TEXT NOT NULL DEFAULT 'en-IN',
          interpreted_query TEXT NOT NULL DEFAULT '',
          findings_json TEXT NOT NULL DEFAULT '[]',
          attack_paths_json TEXT NOT NULL DEFAULT '[]',
          graph_entities_json TEXT NOT NULL DEFAULT '{}',
          evidence_json TEXT NOT NULL DEFAULT '[]',
          report_markdown TEXT NOT NULL DEFAULT '',
          remediation_json TEXT NOT NULL DEFAULT '[]',
          audio_base64 TEXT DEFAULT '',
          created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sentinel_repo_idx ON sentinel_investigations(repo_id, created_at);
        CREATE TABLE IF NOT EXISTS sentinel_finding_statuses (
          finding_id TEXT PRIMARY KEY,
          repo_id TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'open',
          notes TEXT DEFAULT '',
          updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS sentinel_finding_repo_idx ON sentinel_finding_statuses(repo_id);
        """)

def audit(user: dict[str, Any] | None, action: str, resource: str = "", detail: str = "") -> None:
    with _db() as conn:
        conn.execute("INSERT INTO audit_events(github_id,login,action,resource,detail,created_at) VALUES(?,?,?,?,?,?)",
            (user.get("id") if user else None, user.get("login", "anonymous") if user else "anonymous", action, resource[:300], detail[:500], int(time.time())))

def audit_list(limit: int = 100) -> list[dict[str, Any]]:
    with _db() as conn:
        rows = conn.execute("SELECT login,action,resource,detail,created_at FROM audit_events ORDER BY id DESC LIMIT ?", (min(max(limit, 1), 500),)).fetchall()
    return [dict(row) for row in rows]

def save_investigation(repo_id: str, user_id: int | None, record: dict[str, Any]) -> None:
    with _db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS investigations (
            id TEXT PRIMARY KEY, repo_id TEXT NOT NULL, user_id INTEGER, payload TEXT NOT NULL, created_at INTEGER NOT NULL
        )""")
        conn.execute("INSERT OR REPLACE INTO investigations(id,repo_id,user_id,payload,created_at) VALUES(?,?,?,?,?)",
            (record["id"], repo_id, user_id, json.dumps(record), record["created_at"]))

def load_investigations(repo_id: str, limit: int = 100) -> list[dict[str, Any]]:
    with _db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS investigations (
            id TEXT PRIMARY KEY, repo_id TEXT NOT NULL, user_id INTEGER, payload TEXT NOT NULL, created_at INTEGER NOT NULL
        )""")
        rows = conn.execute("SELECT payload FROM investigations WHERE repo_id=? ORDER BY created_at DESC LIMIT ?", (repo_id, limit)).fetchall()
    return [json.loads(row["payload"]) for row in rows]


def save_security_scan(repo_id: str, user_id: int | None, report: dict[str, Any]) -> dict[str, Any]:
    created_at = int(report.get("scanned_at") or time.time())
    current = report.get("findings", [])
    def key(item: dict[str, Any]) -> str:
        return item.get("fingerprint") or hashlib.sha256(
            f"{item.get('path','')}|{item.get('title','')}|{item.get('category','')}".encode()
        ).hexdigest()
    current_map = {key(item): item for item in current}
    with _db() as conn:
        previous = conn.execute(
            "SELECT findings_json,created_at FROM security_scans WHERE repo_id=? ORDER BY id DESC LIMIT 1",
            (repo_id,)
        ).fetchone()
        previous_items = json.loads(previous["findings_json"]) if previous else []
        previous_map = {key(item): item for item in previous_items}
        new_items = [current_map[fingerprint] for fingerprint in current_map.keys() - previous_map.keys()]
        resolved_items = [previous_map[fingerprint] for fingerprint in previous_map.keys() - current_map.keys()]
        delta = {
            "new_count": len(new_items),
            "resolved_count": len(resolved_items),
            "unchanged_count": len(current_map.keys() & previous_map.keys()),
            "new": [{"path": x.get("path"), "title": x.get("title"), "severity": x.get("severity")} for x in new_items[:50]],
            "resolved": [{"path": x.get("path"), "title": x.get("title"), "severity": x.get("severity")} for x in resolved_items[:50]],
            "previous_scan_at": previous["created_at"] if previous else None,
        }
        conn.execute(
            "INSERT INTO security_scans(repo_id,user_id,created_at,summary_json,findings_json,delta_json) VALUES(?,?,?,?,?,?)",
            (repo_id, user_id, created_at, json.dumps(report.get("summary", {})), json.dumps(current), json.dumps(delta))
        )
    return delta


def load_security_scans(repo_id: str, limit: int = 20) -> list[dict[str, Any]]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT created_at,summary_json,delta_json FROM security_scans WHERE repo_id=? ORDER BY id DESC LIMIT ?",
            (repo_id, min(max(limit, 1), 100))
        ).fetchall()
    return [
        {"created_at": row["created_at"], "summary": json.loads(row["summary_json"]), "delta": json.loads(row["delta_json"])}
        for row in rows
    ]


def save_sentinel_investigation(record: dict[str, Any], user_id: int | None = None) -> None:
    """Persist a complete Sentinel investigation record to SQLite."""
    with _db() as conn:
        conn.execute(
            """INSERT OR REPLACE INTO sentinel_investigations (
                id, repo_id, user_id, question, original_transcript, language_code,
                interpreted_query, findings_json, attack_paths_json, graph_entities_json,
                evidence_json, report_markdown, remediation_json, audio_base64, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                record["id"],
                record["repo_id"],
                user_id,
                record.get("question", ""),
                record.get("original_transcript", ""),
                record.get("language_code", "en-IN"),
                record.get("interpreted_query", ""),
                json.dumps(record.get("findings", [])),
                json.dumps(record.get("attack_paths", [])),
                json.dumps(record.get("graph_entities", {})),
                json.dumps(record.get("evidence", [])),
                record.get("report_markdown", ""),
                json.dumps(record.get("remediation", [])),
                record.get("audio_base64", ""),
                record.get("created_at", int(time.time()))
            )
        )


def load_sentinel_investigations(repo_id: str | None = None, limit: int = 50, user_id: int | None = None) -> list[dict[str, Any]]:
    """Retrieve saved Sentinel investigations with optional repository filtering."""
    with _db() as conn:
        if repo_id and user_id is not None:
            rows = conn.execute(
                """SELECT * FROM sentinel_investigations
                WHERE repo_id=? AND (user_id=? OR user_id IS NULL)
                ORDER BY created_at DESC LIMIT ?""",
                (repo_id, user_id, min(max(limit, 1), 200))
            ).fetchall()
        elif repo_id:
            rows = conn.execute(
                """SELECT * FROM sentinel_investigations
                WHERE repo_id=?
                ORDER BY created_at DESC LIMIT ?""",
                (repo_id, min(max(limit, 1), 200))
            ).fetchall()
        elif user_id is not None:
            rows = conn.execute(
                """SELECT * FROM sentinel_investigations
                WHERE user_id=? OR user_id IS NULL
                ORDER BY created_at DESC LIMIT ?""",
                (user_id, min(max(limit, 1), 200))
            ).fetchall()
        else:
            rows = conn.execute(
                """SELECT * FROM sentinel_investigations
                ORDER BY created_at DESC LIMIT ?""",
                (min(max(limit, 1), 200),)
            ).fetchall()

    results = []
    for r in rows:
        results.append({
            "id": r["id"],
            "repo_id": r["repo_id"],
            "user_id": r["user_id"],
            "question": r["question"],
            "original_transcript": r["original_transcript"],
            "language_code": r["language_code"],
            "interpreted_query": r["interpreted_query"],
            "findings": json.loads(r["findings_json"]) if r["findings_json"] else [],
            "attack_paths": json.loads(r["attack_paths_json"]) if r["attack_paths_json"] else [],
            "graph_entities": json.loads(r["graph_entities_json"]) if r["graph_entities_json"] else {},
            "evidence": json.loads(r["evidence_json"]) if r["evidence_json"] else [],
            "report_markdown": r["report_markdown"],
            "remediation": json.loads(r["remediation_json"]) if r["remediation_json"] else [],
            "has_audio": bool(r["audio_base64"]),
            "created_at": r["created_at"],
        })
    return results


def get_sentinel_investigation(investigation_id: str) -> dict[str, Any] | None:
    """Retrieve full details of a specific Sentinel investigation by ID."""
    with _db() as conn:
        row = conn.execute(
            "SELECT * FROM sentinel_investigations WHERE id=?", (investigation_id,)
        ).fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "repo_id": row["repo_id"],
        "user_id": row["user_id"],
        "question": row["question"],
        "original_transcript": row["original_transcript"],
        "language_code": row["language_code"],
        "interpreted_query": row["interpreted_query"],
        "findings": json.loads(row["findings_json"]) if row["findings_json"] else [],
        "attack_paths": json.loads(row["attack_paths_json"]) if row["attack_paths_json"] else [],
        "graph_entities": json.loads(row["graph_entities_json"]) if row["graph_entities_json"] else {},
        "evidence": json.loads(row["evidence_json"]) if row["evidence_json"] else [],
        "report_markdown": row["report_markdown"],
        "remediation": json.loads(row["remediation_json"]) if row["remediation_json"] else [],
        "audio_base64": row["audio_base64"],
        "created_at": row["created_at"],
    }


def update_sentinel_finding_status(repo_id: str, finding_id: str, status: str, notes: str = "") -> dict[str, Any]:
    """Update finding remediation status (open, under_review, fixed, verified)."""
    valid_statuses = {"open", "under_review", "fixed", "verified"}
    norm_status = status.lower().strip()
    if norm_status not in valid_statuses:
        norm_status = "open"
    now = int(time.time())
    with _db() as conn:
        conn.execute(
            """INSERT INTO sentinel_finding_statuses(finding_id, repo_id, status, notes, updated_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(finding_id) DO UPDATE SET
            status=excluded.status, notes=excluded.notes, updated_at=excluded.updated_at""",
            (finding_id, repo_id, norm_status, notes[:500], now)
        )
    return {"finding_id": finding_id, "repo_id": repo_id, "status": norm_status, "updated_at": now}


def get_sentinel_finding_statuses(repo_id: str) -> dict[str, str]:
    """Retrieve a dictionary mapping finding_id -> status for a repository."""
    with _db() as conn:
        rows = conn.execute(
            "SELECT finding_id, status FROM sentinel_finding_statuses WHERE repo_id=?", (repo_id,)
        ).fetchall()
    return {row["finding_id"]: row["status"] for row in rows}


def delete_sentinel_investigation(investigation_id: str, user_id: int | None = None) -> bool:
    """Delete a stored Sentinel investigation."""
    with _db() as conn:
        if user_id is not None:
            cur = conn.execute(
                "DELETE FROM sentinel_investigations WHERE id=? AND (user_id=? OR user_id IS NULL)",
                (investigation_id, user_id)
            )
        else:
            cur = conn.execute(
                "DELETE FROM sentinel_investigations WHERE id=?", (investigation_id,)
            )
        return cur.rowcount > 0

