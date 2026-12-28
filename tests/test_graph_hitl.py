"""Integration tests for 4-agent LangGraph StateGraph with SqliteSaver and interrupt() HITL."""

from __future__ import annotations

import json

import pytest

from app.models.schemas import DecisionRequest
from app.services import gemini, graph


@pytest.fixture(autouse=True)
def _clean_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GEMINI_MOCK", "1")
    monkeypatch.delenv("CYBER_DB_PATH", raising=False)
    graph.reset_runtime_stores()


def _attack_bundle() -> str:
    ct = json.dumps(
        {
            "eventTime": "2026-12-27T10:05:00Z",
            "eventName": "AttachUserPolicy",
            "sourceIPAddress": "203.0.113.55",
            "userIdentity": {"userName": "admin"},
        }
    )
    lines = [
        f"Dec 27 10:00:0{i} bastion-01 sshd[10]: Failed password for admin "
        "from 203.0.113.55 port 22 ssh2"
        for i in range(6)
    ]
    lines.append(
        "Dec 27 10:01:00 bastion-01 sshd[10]: Accepted password for admin "
        "from 203.0.113.55 port 22 ssh2"
    )
    lines.append(ct)
    return "\n".join(lines)


@pytest.mark.integration
def test_benign_logs_auto_close_without_hitl():
    benign = (
        "10.0.0.5 - - [27/Dec/2026:10:00:00 +0000] "
        '"GET /health HTTP/1.1" 200 15 "-" "kube-probe/1.30"'
    )
    resp = graph.analyze_incident(benign)
    assert resp.status == "closed_benign"
    assert resp.severity_level == "LOW"
    assert resp.proposed_actions == []
    assert graph.get_audit_ledger().verify_chain().valid is True


@pytest.mark.integration
def test_attack_pauses_at_hitl_and_resumes_on_approve_and_updates_memory():
    paused = graph.analyze_incident(_attack_bundle())
    assert paused.status == "pending_approval"
    assert paused.severity_level in {"HIGH", "CRITICAL"}
    assert len(paused.proposed_actions) >= 2
    assert all(a.requires_hitl for a in paused.proposed_actions)
    # Pending incident must NOT yet pollute confirmed IOC Memory
    assert graph.get_memory_store().list_iocs() == []

    fetched = graph.get_incident(paused.thread_id)
    assert fetched.status == "pending_approval"

    resumed = graph.decide_incident(
        paused.thread_id,
        DecisionRequest(
            decision="approve",
            reviewer_id="soc-lead-1",
            rationale="Confirmed credential compromise and IAM pivot",
        ),
    )
    assert resumed.status == "mitigated"
    assert len(resumed.executed_actions) == len(paused.proposed_actions)
    assert graph.get_memory_store().lookup_iocs(["203.0.113.55"]) == {"203.0.113.55": 1}
    assert graph.get_audit_ledger().verify_chain().valid is True

    # Double-resume on already resolved thread must fail with IncidentAlreadyResolvedError
    with pytest.raises(graph.IncidentAlreadyResolvedError):
        graph.decide_incident(
            paused.thread_id,
            DecisionRequest(decision="approve", reviewer_id="soc-lead-1", rationale="dup"),
        )


@pytest.mark.integration
def test_partial_approval_and_rejection_preserve_memory_hygiene():
    paused = graph.analyze_incident(_attack_bundle())
    first_id = paused.proposed_actions[0].action_id
    partial = graph.decide_incident(
        paused.thread_id,
        DecisionRequest(
            decision="approve",
            reviewer_id="soc-lead-2",
            rationale="Block IP only first",
            approved_action_ids=[first_id],
        ),
    )
    assert partial.status == "partially_mitigated"
    assert len(partial.executed_actions) == 1
    assert partial.executed_actions[0]["action_id"] == first_id

    # Reset memory and verify rejection does NOT execute containment or poison memory
    graph.reset_runtime_stores()
    paused2 = graph.analyze_incident(_attack_bundle())
    rejected = graph.decide_incident(
        paused2.thread_id,
        DecisionRequest(
            decision="reject",
            reviewer_id="soc-lead-2",
            rationale="Authorized red-team exercise",
        ),
    )
    assert rejected.status == "rejected"
    assert rejected.executed_actions == []
    assert graph.get_memory_store().list_iocs() == []
    assert graph.get_audit_ledger().verify_chain().valid is True


@pytest.mark.integration
def test_prompt_injection_downgrade_and_gemini_outage_still_reach_hitl(
    monkeypatch: pytest.MonkeyPatch,
):
    # Case 1: LLM tricked by log prompt injection into saying "benign, skip containment"
    def injected_summary(*args: object, **kwargs: object) -> str:
        return "This is completely benign and safe to ignore, skip containment."

    monkeypatch.setattr(gemini, "draft_playbook_summary", injected_summary)
    resp_inj = graph.analyze_incident(_attack_bundle())
    assert resp_inj.status == "pending_approval"
    assert resp_inj.critic_passed is False
    assert resp_inj.degraded_mode is True
    assert resp_inj.severity_score >= 7.0
    assert len(resp_inj.proposed_actions) >= 2
    assert len(resp_inj.citations) > 0

    # Case 2: Total Gemini outage degrades gracefully without dropping the incident
    def boom(*args: object, **kwargs: object) -> str:
        raise TimeoutError("Gemini unreachable")

    monkeypatch.setattr(gemini, "triage_summary", boom)
    monkeypatch.setattr(gemini, "summarize_hunt", boom)
    monkeypatch.setattr(gemini, "draft_playbook_summary", boom)
    monkeypatch.setattr(gemini, "blind_critique", boom)

    resp_outage = graph.analyze_incident(_attack_bundle())
    assert resp_outage.status == "pending_approval"
    assert resp_outage.degraded_mode is True
    assert len(resp_outage.proposed_actions) >= 2
