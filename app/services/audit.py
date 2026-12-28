"""Tamper-evident SHA-256 hash-chained SQLite audit ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime

from app.models.schemas import AuditEntry, AuditVerifyResponse

GENESIS_HASH = "GENESIS"


def compute_entry_hash(
    seq: int,
    timestamp: str,
    incident_id: str,
    thread_id: str,
    event_type: str,
    actor: str,
    details: str,
    prev_hash: str,
) -> str:
    """Pure canonical JSON SHA-256 hash chaining helper for an audit entry."""
    payload = json.dumps(
        [seq, timestamp, incident_id, thread_id, event_type, actor, details, prev_hash],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLedger:
    """Append-only SQLite audit log linked via SHA-256 hash chains."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                incident_id TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                details TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def append_entry(
        self,
        incident_id: str,
        thread_id: str,
        event_type: str,
        actor: str,
        details: str,
    ) -> AuditEntry:
        """Append a cryptographically chained lifecycle event to the audit ledger."""
        now = datetime.now(UTC).isoformat()
        with self._lock:
            last = self._conn.execute(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            next_seq = (int(last[0]) + 1) if last else 1
            prev_hash = str(last[1]) if last else GENESIS_HASH
            entry_hash = compute_entry_hash(
                seq=next_seq,
                timestamp=now,
                incident_id=incident_id,
                thread_id=thread_id,
                event_type=event_type,
                actor=actor,
                details=details,
                prev_hash=prev_hash,
            )
            self._conn.execute(
                """
                INSERT INTO audit_log (
                    seq, timestamp, incident_id, thread_id, event_type,
                    actor, details, prev_hash, entry_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    now,
                    incident_id,
                    thread_id,
                    event_type,
                    actor,
                    details,
                    prev_hash,
                    entry_hash,
                ),
            )
            self._conn.commit()
        return AuditEntry(
            seq=next_seq,
            timestamp=now,
            incident_id=incident_id,
            thread_id=thread_id,
            event_type=event_type,
            actor=actor,
            details=details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_entries(self, incident_id: str | None = None) -> list[AuditEntry]:
        """Return ordered audit entries, optionally filtered by `incident_id`."""
        with self._lock:
            if incident_id:
                rows = self._conn.execute(
                    """
                    SELECT seq, timestamp, incident_id, thread_id, event_type,
                           actor, details, prev_hash, entry_hash
                    FROM audit_log WHERE incident_id = ? ORDER BY seq ASC
                    """,
                    (incident_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT seq, timestamp, incident_id, thread_id, event_type,
                           actor, details, prev_hash, entry_hash
                    FROM audit_log ORDER BY seq ASC
                    """
                ).fetchall()
        return [
            AuditEntry(
                seq=int(r[0]),
                timestamp=str(r[1]),
                incident_id=str(r[2]),
                thread_id=str(r[3]),
                event_type=str(r[4]),
                actor=str(r[5]),
                details=str(r[6]),
                prev_hash=str(r[7]),
                entry_hash=str(r[8]),
            )
            for r in rows
        ]

    def verify_chain(self) -> AuditVerifyResponse:
        """Recompute every SHA-256 link in the audit log to detect any tampering."""
        entries = self.list_entries()
        expected_prev = GENESIS_HASH
        for expected_seq, entry in enumerate(entries, start=1):
            if entry.seq != expected_seq or entry.prev_hash != expected_prev:
                return AuditVerifyResponse(
                    valid=False,
                    entries=len(entries),
                    broken_at_seq=entry.seq,
                )
            recomputed = compute_entry_hash(
                seq=entry.seq,
                timestamp=entry.timestamp,
                incident_id=entry.incident_id,
                thread_id=entry.thread_id,
                event_type=entry.event_type,
                actor=entry.actor,
                details=entry.details,
                prev_hash=entry.prev_hash,
            )
            if recomputed != entry.entry_hash:
                return AuditVerifyResponse(
                    valid=False,
                    entries=len(entries),
                    broken_at_seq=entry.seq,
                )
            expected_prev = entry.entry_hash
        return AuditVerifyResponse(valid=True, entries=len(entries), broken_at_seq=None)

    def reset(self) -> None:
        """Clear audit rows (used by offline test fixtures)."""
        with self._lock:
            self._conn.execute("DELETE FROM audit_log")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
