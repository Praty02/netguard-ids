"""SQLite-backed storage for alerts and scoring statistics."""

from __future__ import annotations

import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT NOT NULL,
    src_ip      TEXT,
    dst_ip      TEXT,
    dst_port    INTEGER,
    label       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    confidence  REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS label_counts (
    label TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0
);
"""


class AlertStore:
    def __init__(self, path: str | Path = "netguard.db"):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)

    def record(self, label: str, severity: str, confidence: float, is_attack: bool,
               src_ip: str | None = None, dst_ip: str | None = None, dst_port: int | None = None) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO label_counts(label, count) VALUES (?, 1) "
                "ON CONFLICT(label) DO UPDATE SET count = count + 1",
                (label,),
            )
            if is_attack:
                self._conn.execute(
                    "INSERT INTO alerts(ts, src_ip, dst_ip, dst_port, label, severity, confidence) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (datetime.now(UTC).isoformat(timespec="seconds"), src_ip, dst_ip,
                     dst_port, label, severity, confidence),
                )

    def alerts(self, limit: int = 50, severity: str | None = None) -> list[dict]:
        sql = "SELECT * FROM alerts"
        params: list = []
        if severity:
            sql += " WHERE severity = ?"
            params.append(severity)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params)]

    def stats(self) -> dict:
        with self._lock:
            counts = {r["label"]: r["count"] for r in self._conn.execute("SELECT * FROM label_counts")}
            top_sources = [
                dict(r) for r in self._conn.execute(
                    "SELECT src_ip, COUNT(*) AS alerts FROM alerts WHERE src_ip IS NOT NULL "
                    "GROUP BY src_ip ORDER BY alerts DESC LIMIT 5"
                )
            ]
        total = sum(counts.values())
        attacks = total - counts.get("BENIGN", 0)
        return {
            "total_flows": total,
            "attack_flows": attacks,
            "attack_ratio": round(attacks / total, 4) if total else 0.0,
            "by_label": counts,
            "top_sources": top_sources,
        }

    def reset(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM alerts")
            self._conn.execute("DELETE FROM label_counts")
