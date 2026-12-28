"""Pure Simulate-Before-Commit containment planner and blast-radius calculator."""

from __future__ import annotations

import shlex

from app.models.schemas import (
    ActionType,
    ContainmentAction,
    DetectionFinding,
    DisruptionRisk,
    SecurityEvent,
    SeverityLevel,
)


def _estimate_disruption(action_type: ActionType, host_count: int) -> DisruptionRisk:
    if action_type == "isolate_host":
        return "HIGH"
    if action_type in {"quarantine_iam_key", "revoke_session"}:
        return "MEDIUM"
    if action_type == "block_ip" and host_count > 3:
        return "MEDIUM"
    return "LOW"


def _rollback_for(action_type: ActionType, target: str) -> str:
    q = shlex.quote(target)
    templates: dict[ActionType, str] = {
        "block_ip": f"firewall unblock --ip {q}",
        "revoke_session": f"auth restore-session --principal {q}",
        "quarantine_iam_key": f"iam reenable-access-key --principal {q}",
        "isolate_host": f"edr unisolate --host {q}",
        "monitor_only": f"siem remove-watchlist --target {q}",
        "alert_soc": f"soc close-alert --target {q}",
    }
    return templates[action_type][:256]


def plan_and_simulate_containment(
    findings: list[DetectionFinding],
    severity_level: SeverityLevel,
    events: list[SecurityEvent],
) -> list[ContainmentAction]:
    """Deterministically select mandatory containment actions and simulate blast radius."""
    if not findings:
        return []

    events_by_id = {e.event_id: e for e in events}
    actions: list[ContainmentAction] = []
    seen_pairs: set[tuple[ActionType, str]] = set()

    def _add(
        action_type: ActionType,
        target: str,
        rationale: str,
        ev_ids: list[str],
        requires_hitl: bool,
    ) -> None:
        cleaned_target = (target.strip() or "unknown")[:128]
        key = (action_type, cleaned_target)
        if key in seen_pairs:
            return
        seen_pairs.add(key)
        rel_evs = [events_by_id[eid] for eid in ev_ids if eid in events_by_id]
        hosts = sorted({e.dst_host for e in rel_evs if e.dst_host})
        principals = sorted({e.principal for e in rel_evs if e.principal and e.principal != "-"})
        actions.append(
            ContainmentAction(
                action_id=f"ACT-{len(actions) + 1:03d}",
                action_type=action_type,
                target=cleaned_target,
                rationale=rationale,
                affected_hosts=hosts,
                affected_principals=principals,
                service_disruption_risk=_estimate_disruption(action_type, len(hosts)),
                reversible=True,
                rollback_command=_rollback_for(action_type, cleaned_target),
                requires_hitl=requires_hitl,
            )
        )

    for f in findings:
        rel_evs = [events_by_id[eid] for eid in f.evidence_event_ids if eid in events_by_id]
        primary_ip = next((e.src_ip for e in rel_evs if e.src_ip), f.iocs[0] if f.iocs else "")
        primary_user = next(
            (e.principal for e in rel_evs if e.principal and e.principal != "-"), ""
        )
        primary_host = next((e.dst_host for e in rel_evs if e.dst_host), "")

        if f.rule_id in {"SSH_BRUTE_FORCE", "WAF_EXPLOIT_ATTEMPT"}:
            _add(
                "block_ip",
                primary_ip,
                f"Block external source IP involved in {f.rule_id} ({f.mitre_id})",
                f.evidence_event_ids,
                requires_hitl=True,
            )
        elif f.rule_id == "POST_BRUTE_FORCE_LOGIN":
            if primary_ip:
                _add(
                    "block_ip",
                    primary_ip,
                    f"Block source IP after credential takeover ({f.mitre_id})",
                    f.evidence_event_ids,
                    requires_hitl=True,
                )
            compromised_users = sorted(
                {e.principal for e in rel_evs if e.status == "success" and e.principal}
            )
            for comp_user in compromised_users or ([primary_user] if primary_user else []):
                _add(
                    "revoke_session",
                    comp_user,
                    f"Revoke active sessions for compromised principal '{comp_user}'",
                    f.evidence_event_ids,
                    requires_hitl=True,
                )
        elif f.rule_id == "IAM_PRIVILEGE_ESCALATION":
            _add(
                "quarantine_iam_key",
                primary_user or primary_ip,
                f"Quarantine IAM credentials after {f.rule_id} ({f.mitre_id})",
                f.evidence_event_ids,
                requires_hitl=True,
            )
        elif f.rule_id in {"DNS_TUNNELING_EXFIL", "LARGE_OUTBOUND_EXFIL"}:
            _add(
                "isolate_host",
                primary_ip or primary_host,
                f"Isolate source host exhibiting exfiltration ({f.mitre_id})",
                f.evidence_event_ids,
                requires_hitl=True,
            )
        elif f.rule_id == "KNOWN_MALICIOUS_IOC":
            if severity_level == "LOW":
                _add(
                    "monitor_only",
                    primary_ip,
                    f"Add watchlist IOC {primary_ip} to elevated monitoring",
                    f.evidence_event_ids,
                    requires_hitl=False,
                )
            else:
                _add(
                    "block_ip",
                    primary_ip,
                    f"Block repeat-offender IOC {primary_ip}",
                    f.evidence_event_ids,
                    requires_hitl=True,
                )

    return actions
