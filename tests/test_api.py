"""Integration tests for FastAPI edge security middleware and thin incident/audit routers."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.parsers import MAX_EVENTS_PER_REQUEST
from app.main import app, reset_rate_limiter
from app.services import graph


@pytest.fixture(autouse=True)
def _clean_api_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_MOCK", "1")
    monkeypatch.delenv("CYBER_DB_PATH", raising=False)
    monkeypatch.delenv("API_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("APPROVER_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "120")
    reset_rate_limiter()
    graph.reset_runtime_stores()


def _brute_force_logs() -> str:
    return "\n".join(
        f"Dec 27 10:00:0{i} bastion-01 sshd[10]: Failed password for root "
        "from 203.0.113.90 port 22 ssh2"
        for i in range(6)
    )


@pytest.mark.integration
def test_health_readyz_and_owasp_headers():
    client = TestClient(app)
    r_h = client.get("/health", headers={"X-Request-ID": "req-soc-01"})
    assert r_h.status_code == 200
    assert r_h.json() == {"status": "ok"}
    assert r_h.headers["X-Request-ID"] == "req-soc-01"
    assert r_h.headers["X-Content-Type-Options"] == "nosniff"
    assert r_h.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in r_h.headers["Content-Security-Policy"]

    r_r = client.get("/readyz")
    assert r_r.status_code == 200
    body = r_r.json()
    assert body["status"] == "ready"
    assert body["gemini_mode"] == "offline-mock"
    assert body["checkpointer_mode"] == "in-memory"


@pytest.mark.integration
def test_full_http_incident_hitl_audit_and_memory_lifecycle():
    client = TestClient(app)
    r_in = client.post(
        "/incidents/analyze",
        files={"file": ("../../ssh.log", _brute_force_logs().encode("utf-8"), "text/plain")},
    )
    assert r_in.status_code == 200
    inc = r_in.json()
    assert inc["status"] == "pending_approval"
    thread_id = inc["thread_id"]

    r_get = client.get(f"/incidents/{thread_id}")
    assert r_get.status_code == 200
    assert r_get.json()["thread_id"] == thread_id

    r_dec = client.post(
        f"/incidents/{thread_id}/decision",
        json={
            "decision": "approve",
            "reviewer_id": "lead-analyst",
            "rationale": "Confirmed SSH brute force",
        },
    )
    assert r_dec.status_code == 200
    assert r_dec.json()["status"] == "mitigated"

    # Double-resume returns 409 Conflict
    r_dup = client.post(
        f"/incidents/{thread_id}/decision",
        json={"decision": "approve", "reviewer_id": "lead-analyst", "rationale": "again"},
    )
    assert r_dup.status_code == 409

    # Unknown thread returns 404
    assert client.get("/incidents/thr-doesnotexist").status_code == 404
    assert (
        client.post(
            "/incidents/thr-doesnotexist/decision",
            json={"decision": "reject", "reviewer_id": "x", "rationale": "y"},
        ).status_code
        == 404
    )

    # Audit ledger & Memory endpoints
    r_aud = client.get("/audit")
    assert r_aud.status_code == 200 and len(r_aud.json()) >= 4
    r_ver = client.get("/audit/verify")
    assert r_ver.status_code == 200 and r_ver.json()["valid"] is True
    r_mem = client.get("/memory/iocs")
    assert r_mem.status_code == 200 and r_mem.json()[0]["ioc"] == "203.0.113.90"


@pytest.mark.integration
def test_analyst_vs_approver_auth_separation_and_rate_limiting(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("API_AUTH_TOKEN", "analyst-secret")
    monkeypatch.setenv("APPROVER_AUTH_TOKEN", "approver-secret")
    client = TestClient(app)

    # Open probes remain accessible without auth
    assert client.get("/health").status_code == 200
    assert client.get("/readyz").status_code == 200

    # Unauthenticated analyze -> 401
    assert client.post("/incidents/analyze", json={"logs": _brute_force_logs()}).status_code == 401

    # Analyst token can analyze
    r_in = client.post(
        "/incidents/analyze",
        json={"logs": _brute_force_logs()},
        headers={"X-API-Key": "analyst-secret"},
    )
    assert r_in.status_code == 200
    thread_id = r_in.json()["thread_id"]

    # Analyst token CANNOT self-approve on /decision -> 401
    r_self = client.post(
        f"/incidents/{thread_id}/decision",
        json={"decision": "approve", "reviewer_id": "self", "rationale": "bypass"},
        headers={"X-API-Key": "analyst-secret"},
    )
    assert r_self.status_code == 401

    # Approver token succeeds via Bearer header
    r_ok = client.post(
        f"/incidents/{thread_id}/decision",
        json={"decision": "approve", "reviewer_id": "approver", "rationale": "verified"},
        headers={"Authorization": "Bearer approver-secret"},
    )
    assert r_ok.status_code == 200

    # Rate limit -> 429 with Retry-After
    monkeypatch.delenv("API_AUTH_TOKEN", raising=False)
    monkeypatch.delenv("APPROVER_AUTH_TOKEN", raising=False)
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    reset_rate_limiter()
    assert client.get("/audit").status_code == 200
    assert client.get("/audit").status_code == 200
    r_429 = client.get("/audit")
    assert r_429.status_code == 429
    assert r_429.headers.get("Retry-After") == "60"


@pytest.mark.integration
def test_ingestion_guardrails_400_413_415_and_503_sanitization(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)
    # 415 Unsupported MIME
    r_415 = client.post(
        "/incidents/analyze",
        files={"file": ("malware.exe", b"MZ...", "application/x-msdownload")},
    )
    assert r_415.status_code == 415

    # 400 Empty / unparseable
    assert (
        client.post("/incidents/analyze", json={"logs": "not a valid log line"}).status_code == 400
    )

    # 413 Log-flooding evasion (>500 events)
    flood_line = (
        "Dec 27 10:00:00 host sshd[1]: Failed password for root from 203.0.113.1 port 22 ssh2"
    )
    flood = "\n".join([flood_line] * (MAX_EVENTS_PER_REQUEST + 1))
    assert client.post("/incidents/analyze", json={"logs": flood}).status_code == 413

    # 503 Storage error sanitized (no secret/path leak)
    def broken_store(*args: object, **kwargs: object) -> object:
        raise graph.StorageUnavailableError("/secret/internal/path.db locked")

    monkeypatch.setattr(graph, "analyze_incident", broken_store)
    r_503 = client.post("/incidents/analyze", json={"logs": _brute_force_logs()})
    assert r_503.status_code == 503
    assert "/secret/internal" not in r_503.text
