"""Persistent SQLite Incident & IOC Memory store."""

from __future__ import annotations

import ipaddress
import sqlite3
import threading
from datetime import UTC, datetime

from app.models.schemas import IOCRecord


def _classify_ioc(ioc: str) -> str:
    try:
        ipaddress.ip_address(ioc)
        return "ip"
    except ValueError:
        if "." in ioc:
            return "domain"
        return "principal"


class IncidentMemoryStore:
    """Thread-safe SQLite store remembering confirmed attacker IOCs across incidents."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ioc_memory (
                ioc TEXT PRIMARY KEY,
                ioc_type TEXT NOT NULL,
                seen_count INTEGER NOT NULL,
                last_incident_id TEXT NOT NULL,
                last_seen_at TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    @property
    def mode(self) -> str:
        return "in-memory" if self._db_path == ":memory:" else "sqlite-file"

    def lookup_iocs(self, iocs: list[str]) -> dict[str, int]:
        """Return prior confirmed occurrence counts for the given IOC list."""
        cleaned = sorted({i.strip() for i in iocs if i.strip()})
        if not cleaned:
            return {}
        placeholders = ",".join("?" for _ in cleaned)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT ioc, seen_count FROM ioc_memory WHERE ioc IN ({placeholders})",  # noqa: S608
                cleaned,
            ).fetchall()
        return {str(row[0]): int(row[1]) for row in rows}

    def record_confirmed_iocs(self, iocs: list[str], incident_id: str) -> None:
        """Upsert confirmed IOCs into persistent memory (never called on rejected FPs)."""
        cleaned = sorted({i.strip() for i in iocs if i.strip()})
        if not cleaned:
            return
        now = datetime.now(UTC).isoformat()
        with self._lock:
            for ioc in cleaned:
                ioc_type = _classify_ioc(ioc)
                self._conn.execute(
                    """
                    INSERT INTO ioc_memory (
                        ioc, ioc_type, seen_count, last_incident_id, last_seen_at
                    )
                    VALUES (?, ?, 1, ?, ?)
                    ON CONFLICT(ioc) DO UPDATE SET
                        seen_count = seen_count + 1,
                        last_incident_id = excluded.last_incident_id,
                        last_seen_at = excluded.last_seen_at
                    """,
                    (ioc, ioc_type, incident_id, now),
                )
            self._conn.commit()

    def list_iocs(self) -> list[IOCRecord]:
        """Return all persisted IOCs ordered by highest repeat count."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ioc, ioc_type, seen_count, last_incident_id, last_seen_at
                FROM ioc_memory
                ORDER BY seen_count DESC, ioc ASC
                """
            ).fetchall()
        return [
            IOCRecord(
                ioc=str(r[0]),
                ioc_type=str(r[1]),
                seen_count=int(r[2]),
                last_incident_id=str(r[3]),
                last_seen_at=str(r[4]),
            )
            for r in rows
        ]

    def reset(self) -> None:
        """Clear all stored IOCs (used by offline test fixtures)."""
        with self._lock:
            self._conn.execute("DELETE FROM ioc_memory")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
