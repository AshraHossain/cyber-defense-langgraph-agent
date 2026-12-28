"""Tests for SQLite IOC Memory, SHA-256 Audit Ledger, Containment Adapter, and Gemini service."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app.models.schemas import ContainmentAction, DetectionFinding, SecurityEvent
from app.services import containment, gemini
from app.services.audit import AuditLedger
from app.services.memory import IncidentMemoryStore


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_MOCK", "1")


@pytest.mark.unit
def test_sqlite_memory_store_records_and_increments_iocs(tmp_path: Path):
    store = IncidentMemoryStore(str(tmp_path / "mem.db"))
    try:
        assert store.lookup_iocs(["203.0.113.10"]) == {}
        store.record_confirmed_iocs(["203.0.113.10", "deploy-bot"], incident_id="INC-001")
        assert store.lookup_iocs(["203.0.113.10", "deploy-bot"]) == {
            "203.0.113.10": 1,
            "deploy-bot": 1,
        }
        store.record_confirmed_iocs(["203.0.113.10"], incident_id="INC-002")
        assert store.lookup_iocs(["203.0.113.10"]) == {"203.0.113.10": 2}
        records = store.list_iocs()
        assert len(records) == 2
        assert records[0].ioc == "203.0.113.10" and records[0].seen_count == 2
    finally:
        store.close()


@pytest.mark.unit
def test_audit_ledger_hash_chain_and_tamper_detection(tmp_path: Path):
    ledger = AuditLedger(str(tmp_path / "audit.db"))
    try:
        e1 = ledger.append_entry("INC-1", "thr-1", "incident_detected", "detector", "score=8.5")
        e2 = ledger.append_entry("INC-1", "thr-1", "hitl_paused", "hitl_gate", "2 actions")
        assert e2.prev_hash == e1.entry_hash
        verified = ledger.verify_chain()
        assert verified.valid is True and verified.entries == 2

        # Direct SQL tamper must be caught by verify_chain()
        ledger._conn.execute("UPDATE audit_log SET details = 'tampered' WHERE seq = 1")
        ledger._conn.commit()
        broken = ledger.verify_chain()
        assert broken.valid is False
        assert broken.broken_at_seq == 1
    finally:
        ledger.close()


@pytest.mark.unit
def test_containment_adapter_executes_mock_receipts():
    action = ContainmentAction(
        action_id="ACT-001",
        action_type="block_ip",
        target="203.0.113.10",
        rationale="Block brute force IP",
        rollback_command="firewall unblock --ip 203.0.113.10",
        requires_hitl=True,
    )
    receipts = containment.execute_containment_actions([action])
    assert len(receipts) == 1
    assert receipts[0]["action_id"] == "ACT-001"
    assert receipts[0]["status"] == "executed_mock"
    assert receipts[0]["rollback_command"] == "firewall unblock --ip 203.0.113.10"


@pytest.mark.unit
def test_gemini_retry_policy_and_untrusted_context_isolation(monkeypatch: pytest.MonkeyPatch):
    calls = {"n": 0}

    def transient_fn() -> str:
        calls["n"] += 1
        if calls["n"] < 3:
            raise TimeoutError("timeout")
        return "ok"

    assert gemini._call_with_retry(transient_fn, max_retries=3, base_delay_s=0.0) == "ok"
    assert calls["n"] == 3

    val_calls = {"n": 0}

    def bad_val() -> str:
        val_calls["n"] += 1
        raise ValueError("bad")

    with pytest.raises(ValueError):
        gemini._call_with_retry(bad_val, max_retries=3, base_delay_s=0.0)
    assert val_calls["n"] == 1

    # Mocked live SDK call verifies <untrusted_context> fence and blind critic isolation
    monkeypatch.setenv("GEMINI_MOCK", "0")
    monkeypatch.setenv("GEMINI_API_KEY", "live-test-key-xyz")
    captured_prompts: list[str] = []

    class FakeResp:
        text = "APPROVE: all [EVT-001] citations match raw logs."

    class FakeModels:
        def generate_content(self, model: str, contents: Any) -> FakeResp:
            captured_prompts.append(str(contents))
            return FakeResp()

    class FakeClient:
        def __init__(self, api_key: str, **kwargs: Any) -> None:
            self.models = FakeModels()

    import google.genai as genai_mod

    monkeypatch.setattr(genai_mod, "Client", FakeClient)

    ev = SecurityEvent(
        event_id="EVT-001",
        source_type="ssh",
        src_ip="203.0.113.10",
        dst_host="bastion-01",
        principal="root",
        action="ssh_login",
        status="failed",
        raw_excerpt="Failed password for root from 203.0.113.10",
    )
    finding = DetectionFinding(
        finding_id="FND-001",
        rule_id="SSH_BRUTE_FORCE",
        mitre_id="T1110",
        tactic="Credential Access",
        severity_score=7.5,
        severity_level="HIGH",
        summary="SSH brute force",
        evidence_event_ids=["EVT-001"],
        iocs=["203.0.113.10"],
    )
    out = gemini.blind_critique(
        events=[ev],
        draft_summary="SSH brute force detected [EVT-001].",
        proposed_actions=[],
        severity_score=7.5,
    )
    assert out.startswith("APPROVE:")
    assert "<untrusted_context>" in captured_prompts[-1]
    assert "EVT-001" in captured_prompts[-1]
    assert gemini.triage_summary([finding], [ev], {}) != ""
