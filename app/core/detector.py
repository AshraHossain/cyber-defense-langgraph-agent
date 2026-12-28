"""Pure deterministic threat detection, MITRE ATT&CK attribution, and CVSS-style scoring."""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict

from app.models.schemas import DetectionFinding, SecurityEvent, SeverityLevel

BRUTE_FORCE_THRESHOLD: int = 5
DNS_EXFIL_BYTES_THRESHOLD: int = 250_000
DNS_ENTROPY_THRESHOLD: float = 3.5
DNS_LABEL_MIN_LEN: int = 24

_WAF_ATTACK_RE = re.compile(
    r"(?:union(?:\+|%20|\s)+select|\.\./|%2e%2e|etc/passwd|<script|cmd=|/bin/sh|sqlmap|nikto|acunetix)",
    flags=re.IGNORECASE,
)
_PRIVESC_ACTIONS: frozenset[str] = frozenset(
    {
        "AttachUserPolicy",
        "AttachRolePolicy",
        "PutUserPolicy",
        "PutRolePolicy",
        "CreateAccessKey",
        "UpdateAssumeRolePolicy",
        "AddUserToGroup",
    }
)
_SUSPICIOUS_KNOWN_IPS: frozenset[str] = frozenset(
    {
        "198.51.100.250",
        "203.0.113.250",
    }
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) for DNS tunneling detection."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def score_to_level(score: float) -> SeverityLevel:
    """Map deterministic 0.0-10.0 score to SeverityLevel."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _add_finding(
    findings: list[DetectionFinding],
    rule_id: str,
    mitre_id: str,
    tactic: str,
    score: float,
    summary: str,
    event_ids: list[str],
    iocs: list[str],
) -> None:
    clamped = round(max(0.0, min(10.0, score)), 2)
    findings.append(
        DetectionFinding(
            finding_id=f"FND-{len(findings) + 1:03d}",
            rule_id=rule_id,
            mitre_id=mitre_id,
            tactic=tactic,
            severity_score=clamped,
            severity_level=score_to_level(clamped),
            summary=summary,
            evidence_event_ids=event_ids,
            iocs=sorted({i for i in iocs if i}),
        )
    )


def detect_threats(
    events: list[SecurityEvent],
    prior_ioc_counts: dict[str, int] | None = None,
) -> tuple[list[DetectionFinding], float, SeverityLevel, list[str]]:
    """Run deterministic detection rules and compute overall severity score (pure)."""
    if not events:
        return [], 0.0, "LOW", []

    prior = prior_ioc_counts or {}
    findings: list[DetectionFinding] = []

    # 1. SSH Brute Force (T1110) & Subsequent Valid Account Takeover (T1078)
    ssh_fails_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    ssh_success_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_type == "ssh" and ev.src_ip:
            if ev.status == "failed":
                ssh_fails_by_ip[ev.src_ip].append(ev)
            elif ev.status == "success":
                ssh_success_by_ip[ev.src_ip].append(ev)

    for ip, fail_evs in ssh_fails_by_ip.items():
        if len(fail_evs) >= BRUTE_FORCE_THRESHOLD:
            _add_finding(
                findings,
                rule_id="SSH_BRUTE_FORCE",
                mitre_id="T1110",
                tactic="Credential Access",
                score=7.5,
                summary=f"SSH brute-force detected from {ip} ({len(fail_evs)} failed attempts)",
                event_ids=[e.event_id for e in fail_evs],
                iocs=[ip],
            )
            if ip in ssh_success_by_ip:
                succ_evs = ssh_success_by_ip[ip]
                principals = sorted({e.principal for e in succ_evs if e.principal})
                _add_finding(
                    findings,
                    rule_id="POST_BRUTE_FORCE_LOGIN",
                    mitre_id="T1078",
                    tactic="Initial Access",
                    score=8.8,
                    summary=(
                        f"Successful SSH login from brute-force IP {ip} "
                        f"as {', '.join(principals) or 'unknown'}"
                    ),
                    event_ids=[fail_evs[-1].event_id, *[e.event_id for e in succ_evs]],
                    iocs=[ip, *principals],
                )

    # 2. WAF Web Exploit / Scanner (T1190)
    waf_hits_by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    for ev in events:
        if ev.source_type == "waf":
            ua = str(ev.metadata.get("user_agent", ""))
            haystack = f"{ev.action} {ua}"
            if _WAF_ATTACK_RE.search(haystack):
                waf_hits_by_ip[ev.src_ip or "unknown"].append(ev)

    for ip, waf_evs in waf_hits_by_ip.items():
        _add_finding(
            findings,
            rule_id="WAF_EXPLOIT_ATTEMPT",
            mitre_id="T1190",
            tactic="Initial Access",
            score=7.2 if len(waf_evs) == 1 else 8.0,
            summary=f"WAF exploit signature matched from {ip} ({len(waf_evs)} request(s))",
            event_ids=[e.event_id for e in waf_evs],
            iocs=[ip],
        )

    # 3. CloudTrail IAM Privilege Escalation (T1098)
    for ev in events:
        if ev.source_type == "cloudtrail" and ev.action in _PRIVESC_ACTIONS:
            _add_finding(
                findings,
                rule_id="IAM_PRIVILEGE_ESCALATION",
                mitre_id="T1098",
                tactic="Privilege Escalation",
                score=8.5,
                summary=(
                    f"IAM privilege-escalation API '{ev.action}' by "
                    f"'{ev.principal}' from {ev.src_ip or 'unknown'}"
                ),
                event_ids=[ev.event_id],
                iocs=[i for i in (ev.src_ip, ev.principal) if i],
            )

    # 4. DNS Tunneling (T1071.004) & Exfiltration (T1041)
    for ev in events:
        if ev.source_type == "dns":
            query = str(ev.metadata.get("query", ev.action))
            first_label = query.split(".")[0] if query else ""
            ent = shannon_entropy(first_label)
            if len(first_label) >= DNS_LABEL_MIN_LEN and ent >= DNS_ENTROPY_THRESHOLD:
                _add_finding(
                    findings,
                    rule_id="DNS_TUNNELING_EXFIL",
                    mitre_id="T1071.004",
                    tactic="Exfiltration",
                    score=8.6 if ev.bytes_out >= DNS_EXFIL_BYTES_THRESHOLD else 7.4,
                    summary=(
                        f"High-entropy DNS tunneling from {ev.src_ip} "
                        f"(entropy={ent}, bytes_out={ev.bytes_out})"
                    ),
                    event_ids=[ev.event_id],
                    iocs=[i for i in (ev.src_ip, query) if i],
                )
            elif ev.bytes_out >= DNS_EXFIL_BYTES_THRESHOLD:
                _add_finding(
                    findings,
                    rule_id="LARGE_OUTBOUND_EXFIL",
                    mitre_id="T1041",
                    tactic="Exfiltration",
                    score=7.8,
                    summary=f"Large outbound transfer from {ev.src_ip} ({ev.bytes_out} bytes)",
                    event_ids=[ev.event_id],
                    iocs=[i for i in (ev.src_ip, ev.dst_host) if i],
                )

    # 5. Known Threat-Intel / Repeat-Offender Watchlist IOC hit (even without rule threshold)
    flagged_iocs = {ioc for f in findings for ioc in f.iocs}
    for ev in events:
        if ev.src_ip and ev.src_ip not in flagged_iocs:
            if ev.src_ip in _SUSPICIOUS_KNOWN_IPS or prior.get(ev.src_ip, 0) >= 1:
                _add_finding(
                    findings,
                    rule_id="KNOWN_MALICIOUS_IOC",
                    mitre_id="T1071",
                    tactic="Command and Control",
                    score=3.2 if prior.get(ev.src_ip, 0) < 2 else 6.0,
                    summary=f"Observed traffic from known IOC {ev.src_ip}",
                    event_ids=[ev.event_id],
                    iocs=[ev.src_ip],
                )
                flagged_iocs.add(ev.src_ip)

    if not findings:
        return [], 0.0, "LOW", []

    all_iocs = sorted({ioc for f in findings for ioc in f.iocs})
    base_max = max(f.severity_score for f in findings)
    distinct_tactics = len({f.tactic for f in findings})
    chain_bonus = 0.6 * max(0, distinct_tactics - 1)
    repeat_hits = sum(prior.get(ioc, 0) for ioc in all_iocs)
    memory_bonus = min(1.5, 0.5 * repeat_hits) if repeat_hits > 0 else 0.0

    overall = round(min(10.0, base_max + chain_bonus + memory_bonus), 2)
    return findings, overall, score_to_level(overall), all_iocs
