"""Pure deterministic attack-chain correlator and bounded multi-hop BFS threat hunter."""

from __future__ import annotations

from collections import defaultdict, deque

from app.models.schemas import AttackChain, DetectionFinding, SecurityEvent

_TACTIC_ORDER: dict[str, int] = {
    "Initial Access": 1,
    "Credential Access": 2,
    "Privilege Escalation": 3,
    "Command and Control": 4,
    "Exfiltration": 5,
}


def build_attack_chains(findings: list[DetectionFinding]) -> list[AttackChain]:
    """Group findings sharing an IOC/actor key into ordered kill-chain stages (pure)."""
    if not findings:
        return []

    groups: dict[str, list[DetectionFinding]] = defaultdict(list)
    for f in findings:
        key = f.iocs[0] if f.iocs else f.finding_id
        groups[key].append(f)

    chains: list[AttackChain] = []
    for idx, (actor_key, group) in enumerate(sorted(groups.items()), start=1):
        ordered_stages = sorted(
            {f.tactic for f in group},
            key=lambda t: (_TACTIC_ORDER.get(t, 99), t),
        )
        event_ids: list[str] = []
        for f in group:
            for eid in f.evidence_event_ids:
                if eid not in event_ids:
                    event_ids.append(eid)
        chains.append(
            AttackChain(
                chain_id=f"CHN-{idx:03d}",
                actor_key=actor_key,
                stages=ordered_stages,
                finding_ids=[f.finding_id for f in group],
                event_ids=event_ids,
            )
        )
    return chains


def _event_entities(ev: SecurityEvent) -> set[str]:
    entities: set[str] = set()
    for val in (ev.src_ip, ev.dst_host, ev.principal):
        cleaned = val.strip()
        if cleaned and cleaned not in {"-", "unknown", "waf-edge"}:
            entities.add(cleaned)
    return entities


def hunt_related_events(
    seed_findings: list[DetectionFinding],
    all_events: list[SecurityEvent],
    prior_ioc_counts: dict[str, int] | None = None,
    max_hops: int = 3,
) -> list[SecurityEvent]:
    """Bounded deterministic BFS pivot across batch events via shared IP/principal/host."""
    if not seed_findings or not all_events or max_hops <= 0:
        return []

    prior = prior_ioc_counts or {}
    events_by_id = {ev.event_id: ev for ev in all_events}
    seed_event_ids = {eid for f in seed_findings for eid in f.evidence_event_ids}

    entity_to_events: dict[str, list[SecurityEvent]] = defaultdict(list)
    for ev in all_events:
        for ent in _event_entities(ev):
            entity_to_events[ent].append(ev)

    seed_entities: set[str] = {ioc for f in seed_findings for ioc in f.iocs}
    for eid in seed_event_ids:
        if eid in events_by_id:
            seed_entities.update(_event_entities(events_by_id[eid]))
    for ioc, count in prior.items():
        if count > 0 and ioc in entity_to_events:
            seed_entities.add(ioc)

    visited_entities: set[str] = set(seed_entities)
    discovered_ids: set[str] = set(seed_event_ids)
    queue: deque[tuple[str, int]] = deque((ent, 0) for ent in sorted(seed_entities))

    while queue:
        entity, depth = queue.popleft()
        if depth >= max_hops:
            continue
        for ev in entity_to_events.get(entity, []):
            if ev.event_id not in discovered_ids:
                discovered_ids.add(ev.event_id)
                for next_ent in sorted(_event_entities(ev)):
                    if next_ent not in visited_entities:
                        visited_entities.add(next_ent)
                        queue.append((next_ent, depth + 1))

    return [ev for ev in all_events if ev.event_id in discovered_ids]
