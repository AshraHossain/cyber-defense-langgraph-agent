"""FastAPI entrypoint with edge auth, approver separation, rate limiting, and OWASP headers."""

from __future__ import annotations

import hmac
import os
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from app.routers import audit, incidents
from app.services import gemini, graph

app = FastAPI(
    title="AI Cyber-Defense Multi-Agent System",
    version="0.1.0",
    description=(
        "LangGraph cyber-defense multi-agent service with deterministic SecOps core, "
        "SqliteSaver HITL approvals, IOC memory, and SHA-256 hash-chained audit ledger."
    ),
)
app.include_router(incidents.router)
app.include_router(audit.router)

_OPEN_PATHS: frozenset[str] = frozenset({"/health", "/readyz", "/docs", "/openapi.json"})
_REQUEST_TIMESTAMPS: deque[float] = deque()

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}


def reset_rate_limiter() -> None:
    """Clear the sliding-window rate limiter (used by test fixtures)."""
    _REQUEST_TIMESTAMPS.clear()


def _extract_token(request: Request) -> str:
    provided = request.headers.get("X-API-Key", "").strip()
    if provided:
        return provided
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    return ""


def _check_auth(request: Request) -> bool:
    """Enforce constant-time token auth with optional separate approver token on /decision."""
    is_decision = request.url.path.endswith("/decision") and request.method.upper() == "POST"
    approver_token = os.environ.get("APPROVER_AUTH_TOKEN", "").strip()
    api_token = os.environ.get("API_AUTH_TOKEN", "").strip()

    expected = approver_token if (is_decision and approver_token) else api_token
    if not expected:
        return True
    provided = _extract_token(request)
    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _check_rate_limit(now: float) -> bool:
    limit = int(os.environ.get("RATE_LIMIT_PER_MINUTE", "120"))
    window_start = now - 60.0
    while _REQUEST_TIMESTAMPS and _REQUEST_TIMESTAMPS[0] < window_start:
        _REQUEST_TIMESTAMPS.popleft()
    if len(_REQUEST_TIMESTAMPS) >= limit:
        return False
    _REQUEST_TIMESTAMPS.append(now)
    return True


@app.middleware("http")
async def security_and_telemetry_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Enforce auth, rate limiting, OWASP headers, X-Request-ID, and latency telemetry."""
    req_id = request.headers.get("X-Request-ID") or f"req-{uuid.uuid4().hex[:12]}"
    start = time.perf_counter()

    if request.url.path not in _OPEN_PATHS:
        if not _check_auth(request):
            response: Response = JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized: missing or invalid API token"},
            )
        elif not _check_rate_limit(start):
            response = JSONResponse(
                status_code=429,
                content={"detail": "Too Many Requests: rate limit exceeded"},
                headers={"Retry-After": "60"},
            )
        else:
            response = await call_next(request)
    else:
        response = await call_next(request)

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.2f}"
    for header_name, header_val in SECURITY_HEADERS.items():
        response.headers.setdefault(header_name, header_val)
    return response


@app.get("/health")
def health() -> dict[str, str]:
    """Open liveness probe."""
    return {"status": "ok"}


@app.get("/readyz")
def readyz() -> dict[str, str]:
    """Open readiness probe reporting execution modes (never exposes secrets)."""
    gemini_mode = "live" if gemini._get_live_api_key() is not None else "offline-mock"
    return {
        "status": "ready",
        "version": app.version,
        "agent_engine": "langgraph",
        "gemini_mode": gemini_mode,
        "checkpointer_mode": graph.get_checkpointer_mode(),
        "memory_mode": graph.get_memory_store().mode,
    }
