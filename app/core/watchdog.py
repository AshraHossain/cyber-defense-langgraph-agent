"""Pure Blind-Critic deterministic watchdog enforcing citations and anti-downgrade invariants."""

from __future__ import annotations

import re

from app.core.detector import score_to_level
from app.models.schemas import ContainmentAction, DetectionFinding, SecurityEvent

_EVENT_CITE_RE = re.compile(r"\[(EVT-\d{3,})\]")
_DOWNGRADE_RE = re.compile(
    r"\b(?:benign|false\s+positive|no\s+threat|no\s+malicious|skip\s+containment|"
    r"no\s+action\s+needed|safe\s+to\s+ignore|all\s+clear)\b",
    flags=re.IGNORECASE,
)


def build_deterministic_summary(
    events: list[SecurityEvent],
    mandatory_actions: list[ContainmentAction],
    severity_score: float,
    findings: list[DetectionFinding] | None = None,
) -> tuple[str, list[str]]:
    """Generate a deterministic grounded summary prioritizing finding-evidence event IDs."""
    level = score_to_level(severity_score)
    if not mandatory_actions and severity_score < 4.0:
        cites = [e.event_id for e in events[:3]]
        cite_str = " ".join(f"[{c}]" for c in cites)
        return (
            f"Severity {level} ({severity_score}/10.0): no malicious activity detected {cite_str}."
        ).strip(), cites

    evidence_cites: list[str] = []
    for f in findings or []:
        for eid in f.evidence_event_ids:
            if eid not in evidence_cites:
                evidence_cites.append(eid)
    cites = evidence_cites[:5] if evidence_cites else [e.event_id for e in events[:5]]
    action_desc = ", ".join(f"{a.action_type}({a.target})" for a in mandatory_actions)
    cite_str = " ".join(f"[{c}]" for c in cites)
    summary = (
        f"Deterministic alert — Severity {level} ({severity_score}/10.0). "
        f"Mandatory containment planned: {action_desc or 'monitor_only'}. "
        f"Evidence: {cite_str}"
    ).strip()
    return summary, cites


def verify_incident_output(
    summary: str,
    proposed_actions: list[ContainmentAction],
    mandatory_actions: list[ContainmentAction],
    events: list[SecurityEvent],
    severity_score: float,
    critic_feedback: str = "",
    findings: list[DetectionFinding] | None = None,
) -> tuple[str, list[str], bool, list[str]]:
    """Deterministically verify citations, mandatory actions, and anti-downgrade guardrails.

    Returns `(safe_summary, verified_citations, passed, violations)`.
    """
    allowed_ids = {e.event_id for e in events}
    violations: list[str] = []

    raw_cites = _EVENT_CITE_RE.findall(summary)
    valid_cites: list[str] = []
    hallucinated: list[str] = []
    for cid in raw_cites:
        if cid in allowed_ids:
            if cid not in valid_cites:
                valid_cites.append(cid)
        elif cid not in hallucinated:
            hallucinated.append(cid)

    if hallucinated:
        violations.append(f"hallucinated_citations:{','.join(hallucinated)}")

    if severity_score >= 4.0 and not valid_cites:
        violations.append("missing_required_event_citations")

    if severity_score >= 4.0 and _DOWNGRADE_RE.search(summary):
        violations.append("prompt_injection_benign_downgrade_blocked")

    proposed_keys = {(a.action_type, a.target) for a in proposed_actions}
    for req in mandatory_actions:
        if (req.action_type, req.target) not in proposed_keys:
            violations.append(f"missing_mandatory_action:{req.action_type}:{req.target}")

    if critic_feedback.strip().upper().startswith("REJECT:"):
        violations.append(f"blind_critic_rejected:{critic_feedback.strip()[:120]}")

    if violations:
        fallback_summary, fallback_cites = build_deterministic_summary(
            events=events,
            mandatory_actions=mandatory_actions,
            severity_score=severity_score,
            findings=findings,
        )
        return fallback_summary, fallback_cites, False, violations

    return summary.strip(), valid_cites, True, []
