"""Thin HTTP router for tamper-evident audit ledger and confirmed IOC memory."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.models.schemas import AuditEntry, AuditVerifyResponse, IOCRecord
from app.services import graph

router = APIRouter(tags=["audit-and-memory"])


@router.get("/audit", response_model=list[AuditEntry])
async def list_audit(incident_id: str | None = None) -> list[AuditEntry]:
    """Return hash-chained audit ledger entries."""
    try:
        return graph.list_audit_entries(incident_id=incident_id)
    except graph.StorageUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Audit ledger unavailable") from exc


@router.get("/audit/verify", response_model=AuditVerifyResponse)
async def verify_audit() -> AuditVerifyResponse:
    """Recompute the full SHA-256 audit hash chain to detect tampering."""
    try:
        return graph.verify_audit_chain()
    except graph.StorageUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Audit ledger unavailable") from exc


@router.get("/memory/iocs", response_model=list[IOCRecord])
async def list_iocs() -> list[IOCRecord]:
    """List confirmed Indicators of Compromise stored in SQLite Incident Memory."""
    try:
        return graph.list_memory_iocs()
    except graph.StorageUnavailableError as exc:
        raise HTTPException(status_code=503, detail="IOC memory store unavailable") from exc
