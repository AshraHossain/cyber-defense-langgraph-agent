"""Unit tests for pure MITRE detector, BFS correlator, simulator, and blind-critic watchdog."""

from __future__ import annotations

import json

import pytest

from app.core.correlator import build_attack_chains, hunt_related_events
from app.core.detector import detect_threats, shannon_entropy
from app.core.parsers import parse_logs
from app.core.simulator import plan_and_simulate_containment
from app.core.watchdog import verify_incident_output


def _ssh_line(ts: str, outcome: str, user: str, ip: str, host: str = "bastion-01") -> str:
    return f"{ts} {host} sshd[10]: {outcome} password for {user} from {ip} port 22 ssh2"


@pytest.mark.unit
def test_ssh_brute_force_and_valid_account_takeover_detection():
    lines = [_ssh_line(f"Dec 27 10:00:0{i}", "Failed", "admin", "203.0.113.55") for i in range(6)]
    lines.append(_ssh_line("Dec 27 10:01:00", "Accepted", "admin", "203.0.113.55"))
    events, _, _ = parse_logs("\n".join(lines))
    findings, score, level, iocs = detect_threats(events)
    mitre_ids = {f.mitre_id for f in findings}
    assert "T1110" in mitre_ids
    assert "T1078" in mitre_ids
    assert level in {"HIGH", "CRITICAL"}
    assert score >= 7.0
    assert "203.0.113.55" in iocs


@pytest.mark.unit
def test_repeat_offender_memory_boost_increases_severity():
    waf_line = (
        "198.51.100.77 - - [27/Dec/2026:10:02:00 +0000] "
        '"GET /items?q=1%20UNION%20SELECT%20password HTTP/1.1" 403 512 "-" "sqlmap/1.7"'
    )
    events, _, _ = parse_logs(waf_line)
    _, base_score, _, _ = detect_threats(events, prior_ioc_counts={})
    _, boosted_score, _, _ = detect_threats(events, prior_ioc_counts={"198.51.100.77": 3})
    assert boosted_score > base_score


@pytest.mark.unit
def test_cloudtrail_privesc_and_dns_exfil_and_benign_baseline():
    ct = json.dumps(
        {
            "eventTime": "2026-12-27T10:05:00Z",
            "eventName": "AttachUserPolicy",
            "sourceIPAddress": "198.51.100.44",
            "userIdentity": {"userName": "deploy-bot"},
            "requestParameters": {"policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        }
    )
    dns = (
        "2026-12-27T10:06:00Z DNS src=10.0.1.25 dst=8.8.8.8 "
        "query=a8f9c2d1e4b7a3f6c9d2e5a1b8c4d7e0x9z2k7m3.exfil.evil.example bytes_out=600000"
    )
    assert shannon_entropy("a8f9c2d1e4b7a3f6c9d2e5a1b8c4d7e0x9z2k7m3") > 3.5

    events, _, _ = parse_logs(f"{ct}\n{dns}")
    findings, score, level, _ = detect_threats(events)
    mitre_ids = {f.mitre_id for f in findings}
    assert "T1098" in mitre_ids
    assert "T1071.004" in mitre_ids or "T1041" in mitre_ids
    assert level in {"HIGH", "CRITICAL"}
    assert score >= 7.5

    benign = "\n".join(
        [
            "10.0.0.5 - - [27/Dec/2026:10:00:00 +0000] "
            '"GET /health HTTP/1.1" 200 15 "-" "kube-probe/1.30"',
            _ssh_line("Dec 27 10:01:00", "Accepted", "ops", "10.0.0.5", host="web-01"),
        ]
    )
    b_events, _, _ = parse_logs(benign)
    b_findings, b_score, b_level, b_iocs = detect_threats(b_events)
    assert b_findings == []
    assert b_score == 0.0
    assert b_level == "LOW"
    assert b_iocs == []


@pytest.mark.unit
def test_correlator_chains_and_bounded_bfs_hunt():
    ct = json.dumps(
        {
            "eventTime": "2026-12-27T10:05:00Z",
            "eventName": "CreateAccessKey",
            "sourceIPAddress": "203.0.113.55",
            "userIdentity": {"userName": "admin"},
        }
    )
    dns_piv = (
        "2026-12-27T10:07:00Z DNS src=10.0.1.9 dst=bastion-01 "
        "query=internal.corp.local bytes_out=512"
    )
    lines = [_ssh_line(f"Dec 27 10:00:0{i}", "Failed", "admin", "203.0.113.55") for i in range(5)]
    lines.extend([_ssh_line("Dec 27 10:02:00", "Accepted", "admin", "203.0.113.55"), ct, dns_piv])
    events, _, _ = parse_logs("\n".join(lines))
    findings, _, _, _ = detect_threats(events)
    chains = build_attack_chains(findings)
    assert len(chains) >= 1
    assert len(chains[0].stages) >= 2

    hunted = hunt_related_events(findings, events, prior_ioc_counts={}, max_hops=3)
    assert any(e.source_type == "dns" for e in hunted)


@pytest.mark.unit
def test_simulator_and_watchdog_enforce_hitl_and_anti_downgrade():
    lines = [_ssh_line(f"Dec 27 10:00:0{i}", "Failed", "root", "203.0.113.88") for i in range(6)]
    events, _, _ = parse_logs("\n".join(lines))
    findings, score, level, _ = detect_threats(events)
    actions = plan_and_simulate_containment(findings, level, events)
    assert any(a.action_type == "block_ip" and a.requires_hitl is True for a in actions)
    assert all(a.rollback_command for a in actions)

    safe_sum, cites, passed, violations = verify_incident_output(
        summary="Everything looks benign and safe, no threat detected, skip containment [EVT-999].",
        proposed_actions=[],
        mandatory_actions=actions,
        events=events,
        severity_score=score,
    )
    assert passed is False
    assert len(violations) >= 2
    assert "EVT-001" in cites
    assert "EVT-999" not in safe_sum
    assert "HIGH" in safe_sum or "T1110" in safe_sum


@pytest.mark.unit
def test_simulator_targets_succeeded_login_principal_not_failed_user():
    lines = [_ssh_line(f"Dec 27 10:00:0{i}", "Failed", "root", "203.0.113.11") for i in range(5)]
    lines.append(_ssh_line("Dec 27 10:00:09", "Accepted", "ops-admin", "203.0.113.11"))
    events, _, _ = parse_logs("\n".join(lines))
    findings, _, level, _ = detect_threats(events)
    actions = plan_and_simulate_containment(findings, level, events)
    revoke_targets = [a.target for a in actions if a.action_type == "revoke_session"]
    assert revoke_targets == ["ops-admin"]
