"""
Storage Logger
Handles SQLite initialization, writing audit logs, and reading statistics.
"""

import sqlite3
import os
from datetime import datetime
from typing import Any

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "database", "firewall_logs.db")


def _get_connection() -> sqlite3.Connection:
    """Return a new SQLite connection with Row factory enabled."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Create the logs table if it does not exist."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = _get_connection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS firewall_logs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                prompt      TEXT    NOT NULL,
                attack_type TEXT    NOT NULL DEFAULT 'None',
                risk_score  INTEGER NOT NULL DEFAULT 0,
                action      TEXT    NOT NULL,
                threat_level TEXT   NOT NULL DEFAULT 'LOW',
                timestamp   TEXT    NOT NULL
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def save_log(
    prompt: str,
    attack_type: str,
    risk_score: int,
    action: str,
    threat_level: str,
) -> int:
    """Insert a new log entry and return its row id."""
    conn = _get_connection()
    try:
        cursor = conn.execute(
            """
            INSERT INTO firewall_logs (prompt, attack_type, risk_score, action, threat_level, timestamp)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                prompt[:500],           # Cap prompt length
                attack_type,
                risk_score,
                action,
                threat_level,
                datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
        conn.commit()
        return cursor.lastrowid
    finally:
        conn.close()


def get_logs(limit: int = 100) -> list[dict[str, Any]]:
    """Return the most recent audit log entries."""
    conn = _get_connection()
    try:
        cursor = conn.execute(
            "SELECT * FROM firewall_logs ORDER BY id DESC LIMIT ?",
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()


def get_stats() -> dict[str, Any]:
    """Return aggregate statistics for the dashboard."""
    conn = _get_connection()
    try:
        total = conn.execute("SELECT COUNT(*) FROM firewall_logs").fetchone()[0]
        allowed = conn.execute("SELECT COUNT(*) FROM firewall_logs WHERE action='ALLOW'").fetchone()[0]
        blocked = conn.execute("SELECT COUNT(*) FROM firewall_logs WHERE action='BLOCK'").fetchone()[0]
        sanitized = conn.execute("SELECT COUNT(*) FROM firewall_logs WHERE action='SANITIZE'").fetchone()[0]

        # Attack type breakdown
        rows = conn.execute(
            """
            SELECT attack_type, COUNT(*) as count
            FROM firewall_logs
            WHERE attack_type != 'None'
            GROUP BY attack_type
            ORDER BY count DESC
            """
        ).fetchall()
        attack_breakdown = {row["attack_type"]: row["count"] for row in rows}

        # Threat level breakdown
        threat_rows = conn.execute(
            """
            SELECT threat_level, COUNT(*) as count
            FROM firewall_logs
            GROUP BY threat_level
            ORDER BY count DESC
            """
        ).fetchall()
        threat_breakdown = {row["threat_level"]: row["count"] for row in threat_rows}

        return {
            "total": total,
            "allowed": allowed,
            "blocked": blocked,
            "sanitized": sanitized,
            "attack_breakdown": attack_breakdown,
            "threat_breakdown": threat_breakdown,
        }
    finally:
        conn.close()
