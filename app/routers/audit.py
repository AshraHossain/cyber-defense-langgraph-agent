"""Thin HTTP router for tamper-evident audit ledger and confirmed IOC memory."""

from __future__ import annotations

from fastapi import APIRouter

from app.models.schemas import AuditEntry, AuditVerifyResponse, IOCRecord
from app.services import graph

router = APIRouter(tags=["audit-and-memory"])


@router.get("/audit", response_model=list[AuditEntry])
async def list_audit(incident_id: str | None = None) -> list[AuditEntry]:
    """Return hash-chained audit ledger entries."""
    return graph.get_audit_ledger().list_entries(incident_id=incident_id)


@router.get("/audit/verify", response_model=AuditVerifyResponse)
async def verify_audit() -> AuditVerifyResponse:
    """Recompute the full SHA-256 audit hash chain to detect tampering."""
    return graph.get_audit_ledger().verify_chain()


@router.get("/memory/iocs", response_model=list[IOCRecord])
async def list_iocs() -> list[IOCRecord]:
    """List confirmed Indicators of Compromise stored in SQLite Incident Memory."""
    return graph.get_memory_store().list_iocs()
