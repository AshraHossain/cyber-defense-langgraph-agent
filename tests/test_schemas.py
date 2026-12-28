"""Unit tests for frozen Pydantic schemas."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.models.schemas import (
    AgentStepTrace,
    AnalyzeRequest,
    AttackChain,
    AuditEntry,
    AuditVerifyResponse,
    ContainmentAction,
    DecisionRequest,
    DetectionFinding,
    IncidentResponse,
    IOCRecord,
    SecurityEvent,
)


@pytest.mark.unit
def test_security_event_and_finding_are_frozen():
    ev = SecurityEvent(
        event_id="EVT-001",
        timestamp="2026-12-27T10:00:00Z",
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
        summary="SSH brute force detected",
        evidence_event_ids=["EVT-001"],
        iocs=["203.0.113.10"],
    )
    with pytest.raises(ValidationError):
        ev.src_ip = "1.2.3.4"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        finding.severity_score = 0.0  # type: ignore[misc]


@pytest.mark.unit
def test_analyze_and_decision_request_validation():
    req = AnalyzeRequest(logs="Dec 27 10:00:00 host sshd[1]: Failed password for root from 1.2.3.4")
    assert req.log_type == "auto"

    with pytest.raises(ValidationError):
        AnalyzeRequest(logs="")

    dec = DecisionRequest(
        decision="approve",
        reviewer_id="sec-lead-1",
        rationale="Confirmed brute force with IAM pivot",
        approved_action_ids=["ACT-001"],
    )
    assert dec.decision == "approve"

    with pytest.raises(ValidationError):
        DecisionRequest(decision="maybe", reviewer_id="sec", rationale="nope")  # type: ignore[arg-type]


@pytest.mark.unit
def test_incident_response_and_audit_schemas():
    chain = AttackChain(
        chain_id="CHN-001",
        actor_key="203.0.113.10",
        stages=["Credential Access", "Privilege Escalation"],
        finding_ids=["FND-001"],
        event_ids=["EVT-001"],
    )
    action = ContainmentAction(
        action_id="ACT-001",
        action_type="block_ip",
        target="203.0.113.10",
        rationale="Block active brute-force source",
        affected_hosts=["bastion-01"],
        affected_principals=["root"],
        service_disruption_risk="LOW",
        reversible=True,
        rollback_command="unblock_ip 203.0.113.10",
        requires_hitl=True,
    )
    step = AgentStepTrace(node="triage_agent", detail="severity=HIGH", elapsed_ms=1.5)
    resp = IncidentResponse(
        incident_id="INC-001",
        thread_id="thr-001",
        status="pending_approval",
        severity_score=8.2,
        severity_level="HIGH",
        mitre_techniques=["T1110"],
        attack_chains=[chain],
        proposed_actions=[action],
        summary="Brute force detected [EVT-001].",
        citations=["EVT-001"],
        critic_passed=True,
        trace=[step],
    )
    assert resp.degraded_mode is False
    assert resp.unparsed_lines == 0
    assert resp.executed_actions == []

    audit = AuditEntry(
        seq=1,
        timestamp="2026-12-27T10:00:00Z",
        incident_id="INC-001",
        thread_id="thr-001",
        event_type="hitl_paused",
        actor="hitl_gate",
        details="Paused for approval",
        prev_hash="GENESIS",
        entry_hash="abc123",
    )
    verify = AuditVerifyResponse(valid=True, entries=1)
    ioc = IOCRecord(
        ioc="203.0.113.10",
        ioc_type="ip",
        seen_count=2,
        last_incident_id="INC-001",
        last_seen_at="2026-12-27T10:00:00Z",
    )
    assert audit.seq == 1 and verify.valid is True and ioc.seen_count == 2
