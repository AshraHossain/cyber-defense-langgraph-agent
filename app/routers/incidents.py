"""Thin HTTP router for incident log analysis and HITL decision resume."""

from __future__ import annotations

import json
import os
import re
from typing import Annotated

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from pydantic import ValidationError

from app.core.parsers import EventLimitExceededError
from app.models.schemas import AnalyzeRequest, DecisionRequest, IncidentResponse
from app.services import graph

router = APIRouter(prefix="/incidents", tags=["incidents"])

MAX_LOG_BYTES: int = 5 * 1024 * 1024  # 5 MB
ALLOWED_LOG_MIMES: frozenset[str] = frozenset(
    {
        "text/plain",
        "application/json",
        "text/x-log",
        "application/x-ndjson",
    }
)
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_source_name(raw_name: str | None) -> str | None:
    """Strip path traversal components from caller-supplied filenames."""
    if not raw_name:
        return None
    base = os.path.basename(raw_name.replace("\\", "/")).strip()
    cleaned = _SAFE_NAME_RE.sub("_", base).strip("._-")
    return cleaned[:128] if cleaned else None


@router.post("/analyze", response_model=IncidentResponse)
async def analyze(
    request: Request,
    file: Annotated[UploadFile | None, File()] = None,
) -> IncidentResponse:
    """Ingest security logs via JSON or multipart upload and run the LangGraph defense agent."""
    raw_logs = ""
    log_type = "auto"
    source_name: str | None = None

    if file is not None:
        mime = (file.content_type or "text/plain").split(";")[0].strip().lower()
        if mime not in ALLOWED_LOG_MIMES:
            raise HTTPException(
                status_code=415,
                detail=f"Unsupported media type '{mime}'. Allowed: {sorted(ALLOWED_LOG_MIMES)}",
            )
        raw_bytes = await file.read(MAX_LOG_BYTES + 1)
        if len(raw_bytes) > MAX_LOG_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Payload size exceeds {MAX_LOG_BYTES} byte limit",
            )
        raw_logs = raw_bytes.decode("utf-8", errors="replace")
        source_name = sanitize_source_name(file.filename)
    else:
        content_type = request.headers.get("content-type", "")
        mime = content_type.split(";")[0].strip().lower() if content_type else "text/plain"
        if mime not in ALLOWED_LOG_MIMES:
            raise HTTPException(
                status_code=415,
                detail=f"Unsupported media type '{mime}'. Allowed: {sorted(ALLOWED_LOG_MIMES)}",
            )
        body_bytes = await request.body()
        if len(body_bytes) > MAX_LOG_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Payload size {len(body_bytes)} exceeds {MAX_LOG_BYTES} byte limit",
            )
        if mime == "application/json":
            try:
                payload = json.loads(body_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise HTTPException(status_code=400, detail="Malformed JSON request body") from exc
            try:
                req = AnalyzeRequest.model_validate(payload)
            except ValidationError as exc:
                raise HTTPException(status_code=422, detail=exc.errors()) from exc
            raw_logs = req.logs
            log_type = req.log_type
            source_name = sanitize_source_name(req.source_name)
        else:
            raw_logs = body_bytes.decode("utf-8", errors="replace")

    if not raw_logs.strip():
        raise HTTPException(status_code=400, detail="No security log content provided")

    try:
        return graph.analyze_incident(
            raw_logs=raw_logs,
            log_type=log_type,
            source_name=source_name,
        )
    except EventLimitExceededError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except graph.StorageUnavailableError as exc:
        raise HTTPException(
            status_code=503,
            detail="Incident checkpoint or audit store unavailable",
        ) from exc


@router.get("/{thread_id}", response_model=IncidentResponse)
async def get_incident(thread_id: str) -> IncidentResponse:
    """Retrieve the current checkpointed state of an incident."""
    try:
        return graph.get_incident(thread_id)
    except graph.IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Incident not found") from exc
    except graph.StorageUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Checkpoint store unavailable") from exc


@router.post("/{thread_id}/decision", response_model=IncidentResponse)
async def decide_incident(thread_id: str, decision: DecisionRequest) -> IncidentResponse:
    """Resume a paused HITL incident with an explicit approve or reject decision."""
    try:
        return graph.decide_incident(thread_id, decision)
    except graph.IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Incident not found") from exc
    except graph.IncidentAlreadyResolvedError as exc:
        raise HTTPException(status_code=409, detail="Incident is already resolved") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except graph.StorageUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Persistence store unavailable") from exc
