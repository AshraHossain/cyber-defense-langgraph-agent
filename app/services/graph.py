"""4-Agent LangGraph StateGraph with SqliteSaver checkpointing and interrupt() HITL gate."""

from __future__ import annotations

import os
import sqlite3
import time
import uuid
from typing import Any, TypedDict

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from app.core import correlator, detector, parsers, simulator, watchdog
from app.models.schemas import (
    AgentStepTrace,
    AttackChain,
    AuditEntry,
    AuditVerifyResponse,
    ContainmentAction,
    DecisionRequest,
    DetectionFinding,
    IncidentResponse,
    IncidentStatus,
    IOCRecord,
    SecurityEvent,
    SeverityLevel,
)
from app.services import containment, gemini
from app.services.audit import AuditLedger
from app.services.memory import IncidentMemoryStore

MAX_HUNTER_STEPS = 3
MAX_CRITIC_RETRIES = 2
WALL_CLOCK_TIMEOUT_S = 30.0


class IncidentNotFoundError(KeyError):
    """Raised when a requested thread_id does not exist in checkpoints."""


class IncidentAlreadyResolvedError(ValueError):
    """Raised when attempting to submit a HITL decision on a resolved incident."""


class StorageUnavailableError(RuntimeError):
    """Raised when local SQLite checkpoint, memory, or audit storage fails."""


class CyberGraphState(TypedDict, total=False):
    """Serializable LangGraph state persisted across SqliteSaver checkpoints."""

    incident_id: str
    thread_id: str
    started_at: float
    log_type: str
    events: list[dict[str, Any]]
    unparsed_lines: int
    redactions_applied: int
    memory_hits: dict[str, int]
    findings: list[dict[str, Any]]
    severity_score: float
    severity_level: str
    extracted_iocs: list[str]
    attack_chains: list[dict[str, Any]]
    hunted_events: list[dict[str, Any]]
    triage_brief: str
    hunt_brief: str
    proposed_actions: list[dict[str, Any]]
    mandatory_actions: list[dict[str, Any]]
    draft_summary: str
    final_summary: str
    citations: list[str]
    critic_attempts: int
    critic_violations: list[str]
    critic_passed: bool
    degraded_mode: bool
    human_decision: dict[str, Any] | None
    executed_actions: list[dict[str, Any]]
    status: str
    trace: list[dict[str, Any]]


class _RuntimeBundle:
    """Lazy runtime container for SQLite Memory, Audit Ledger, Checkpointer, and Compiled Graph."""

    def __init__(self) -> None:
        self.db_path = os.environ.get("CYBER_DB_PATH", "").strip() or ":memory:"
        self.memory = IncidentMemoryStore(self.db_path)
        self.audit = AuditLedger(self.db_path)
        self._cp_conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.checkpointer = SqliteSaver(self._cp_conn)
        self.checkpointer.setup()
        self.graph = _compile_graph(self.memory, self.audit, self.checkpointer)
        self.known_threads: set[str] = set()

    def close(self) -> None:
        self.memory.close()
        self.audit.close()
        self._cp_conn.close()


_RUNTIME: _RuntimeBundle | None = None


def _get_runtime() -> _RuntimeBundle:
    global _RUNTIME
    desired = os.environ.get("CYBER_DB_PATH", "").strip() or ":memory:"
    if _RUNTIME is None or _RUNTIME.db_path != desired:
        if _RUNTIME is not None:
            _RUNTIME.close()
        _RUNTIME = _RuntimeBundle()
    return _RUNTIME


def get_memory_store() -> IncidentMemoryStore:
    return _get_runtime().memory


def get_audit_ledger() -> AuditLedger:
    return _get_runtime().audit


def list_audit_entries(incident_id: str | None = None) -> list[AuditEntry]:
    try:
        return _get_runtime().audit.list_entries(incident_id=incident_id)
    except sqlite3.Error as exc:
        raise StorageUnavailableError("Audit ledger unavailable") from exc


def verify_audit_chain() -> AuditVerifyResponse:
    try:
        return _get_runtime().audit.verify_chain()
    except sqlite3.Error as exc:
        raise StorageUnavailableError("Audit ledger unavailable") from exc


def list_memory_iocs() -> list[IOCRecord]:
    try:
        return _get_runtime().memory.list_iocs()
    except sqlite3.Error as exc:
        raise StorageUnavailableError("IOC memory store unavailable") from exc


def get_checkpointer_mode() -> str:
    return "in-memory" if _get_runtime().db_path == ":memory:" else "sqlite-file"


def reset_runtime_stores() -> None:
    """Reset in-memory/SQLite runtime stores and checkpointer (used by test fixtures)."""
    global _RUNTIME
    if _RUNTIME is not None:
        _RUNTIME.close()
    _RUNTIME = None
    _get_runtime()


def _trace(state: CyberGraphState, node: str, detail: str, t0: float) -> list[dict[str, Any]]:
    elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
    return [*state.get("trace", []), {"node": node, "detail": detail[:512], "elapsed_ms": elapsed}]


def _compile_graph(
    memory: IncidentMemoryStore,
    audit: AuditLedger,
    checkpointer: SqliteSaver,
) -> Any:
    def parse_and_detect_node(state: CyberGraphState) -> CyberGraphState:
        t0 = time.perf_counter()
        events = [SecurityEvent.model_validate(e) for e in state.get("events", [])]
        unparsed = int(state.get("unparsed_lines", 0))
        redactions = int(state.get("redactions_applied", 0))
        candidate_iocs = sorted(
            {val for ev in events for val in (ev.src_ip, ev.principal) if val and val != "-"}
        )
        prior_hits = memory.lookup_iocs(candidate_iocs)
        findings, score, level, extracted_iocs = detector.detect_threats(
            events,
            prior_ioc_counts=prior_hits,
        )
        chains = correlator.build_attack_chains(findings)
        audit.append_entry(
            incident_id=state["incident_id"],
            thread_id=state["thread_id"],
            event_type="incident_detected",
            actor="parse_and_detect",
            details=f"events={len(events)} findings={len(findings)} severity={level}({score})",
        )
        return {
            "unparsed_lines": unparsed,
            "redactions_applied": redactions,
            "memory_hits": prior_hits,
            "findings": [f.model_dump() for f in findings],
            "severity_score": score,
            "severity_level": level,
            "extracted_iocs": extracted_iocs,
            "attack_chains": [c.model_dump() for c in chains],
            "trace": _trace(
                state,
                "parse_and_detect",
                f"events={len(events)} findings={len(findings)} "
                f"score={score} redactions={redactions}",
                t0,
            ),
        }

    def triage_agent_node(state: CyberGraphState) -> CyberGraphState:
        t0 = time.perf_counter()
        events = [SecurityEvent.model_validate(e) for e in state.get("events", [])]
        findings = [DetectionFinding.model_validate(f) for f in state.get("findings", [])]
        degraded = state.get("degraded_mode", False)
        try:
            brief = gemini.triage_summary(findings, events, state.get("memory_hits", {}))
            mem_cnt = len(state.get("memory_hits", {}))
            detail = f"severity={state.get('severity_level')} memory_hits={mem_cnt}"
        except Exception:
            brief, _ = watchdog.build_deterministic_summary(
                events=events,
                mandatory_actions=[],
                severity_score=state.get("severity_score", 0.0),
            )
            degraded = True
            detail = "degraded_deterministic_triage"
        return {
            "triage_brief": brief,
            "degraded_mode": degraded,
            "trace": _trace(state, "triage_agent", detail, t0),
        }

    def threat_hunter_node(state: CyberGraphState) -> CyberGraphState:
        t0 = time.perf_counter()
        events = [SecurityEvent.model_validate(e) for e in state.get("events", [])]
        findings = [DetectionFinding.model_validate(f) for f in state.get("findings", [])]
        chains = [AttackChain.model_validate(c) for c in state.get("attack_chains", [])]
        hunted = correlator.hunt_related_events(
            seed_findings=findings,
            all_events=events,
            prior_ioc_counts=state.get("memory_hits", {}),
            max_hops=MAX_HUNTER_STEPS,
        )
        degraded = state.get("degraded_mode", False)
        try:
            hunt_brief = gemini.summarize_hunt(chains, hunted)
            detail = f"chains={len(chains)} pivoted_events={len(hunted)}"
        except Exception:
            hunt_brief = f"Deterministic BFS hunt pivoted across {len(hunted)} related event(s)."
            degraded = True
            detail = f"degraded_bfs_hunt events={len(hunted)}"
        return {
            "hunted_events": [e.model_dump() for e in hunted],
            "hunt_brief": hunt_brief,
            "degraded_mode": degraded,
            "trace": _trace(state, "threat_hunter", detail, t0),
        }

    def response_planner_node(state: CyberGraphState) -> CyberGraphState:
        t0 = time.perf_counter()
        events = [SecurityEvent.model_validate(e) for e in state.get("events", [])]
        findings = [DetectionFinding.model_validate(f) for f in state.get("findings", [])]
        level: SeverityLevel = state.get("severity_level", "LOW")  # type: ignore[assignment]
        mandatory = simulator.plan_and_simulate_containment(findings, level, events)
        degraded = state.get("degraded_mode", False)
        elapsed_wall = time.monotonic() - state.get("started_at", time.monotonic())
        if elapsed_wall >= WALL_CLOCK_TIMEOUT_S:
            draft, _ = watchdog.build_deterministic_summary(
                events=events,
                mandatory_actions=mandatory,
                severity_score=state.get("severity_score", 0.0),
            )
            degraded = True
            detail = f"wall_clock_budget_fallback actions={len(mandatory)}"
        else:
            try:
                draft = gemini.draft_playbook_summary(
                    findings=findings,
                    actions=mandatory,
                    events=events,
                    severity_score=state.get("severity_score", 0.0),
                    prior_violations=state.get("critic_violations"),
                )
                detail = f"actions={len(mandatory)} attempt={state.get('critic_attempts', 0) + 1}"
            except Exception:
                draft, _ = watchdog.build_deterministic_summary(
                    events=events,
                    mandatory_actions=mandatory,
                    severity_score=state.get("severity_score", 0.0),
                )
                degraded = True
                detail = f"degraded_deterministic_plan actions={len(mandatory)}"
        dumped_actions = [a.model_dump() for a in mandatory]
        return {
            "mandatory_actions": dumped_actions,
            "proposed_actions": dumped_actions,
            "draft_summary": draft,
            "degraded_mode": degraded,
            "trace": _trace(state, "response_planner", detail, t0),
        }

    def blind_critic_node(state: CyberGraphState) -> CyberGraphState:
        t0 = time.perf_counter()
        events = [SecurityEvent.model_validate(e) for e in state.get("events", [])]
        findings = [DetectionFinding.model_validate(f) for f in state.get("findings", [])]
        proposed = [ContainmentAction.model_validate(a) for a in state.get("proposed_actions", [])]
        mandatory = [
            ContainmentAction.model_validate(a) for a in state.get("mandatory_actions", [])
        ]
        attempts = state.get("critic_attempts", 0) + 1
        degraded = state.get("degraded_mode", False)
        prio_ids = {eid for f in findings for eid in f.evidence_event_ids}

        critic_feedback = ""
        try:
            critic_feedback = gemini.blind_critique(
                events=events,
                draft_summary=state.get("draft_summary", ""),
                proposed_actions=proposed,
                severity_score=state.get("severity_score", 0.0),
                priority_event_ids=prio_ids,
            )
        except Exception:
            degraded = True

        safe_summary, verified_cites, passed, violations = watchdog.verify_incident_output(
            summary=state.get("draft_summary", ""),
            proposed_actions=proposed,
            mandatory_actions=mandatory,
            events=events,
            severity_score=state.get("severity_score", 0.0),
            critic_feedback=critic_feedback,
            findings=findings,
        )
        if not passed and attempts >= MAX_CRITIC_RETRIES:
            degraded = True
        detail = f"passed={passed} attempt={attempts} violations={violations}"
        return {
            "final_summary": safe_summary,
            "citations": verified_cites,
            "critic_attempts": attempts,
            "critic_violations": violations,
            "critic_passed": passed,
            "degraded_mode": degraded,
            "trace": _trace(state, "blind_critic", detail, t0),
        }

    def hitl_gate_node(state: CyberGraphState) -> CyberGraphState:
        t0 = time.perf_counter()
        proposed = [ContainmentAction.model_validate(a) for a in state.get("proposed_actions", [])]
        needs_hitl = any(a.requires_hitl for a in proposed)
        if not needs_hitl:
            return {
                "human_decision": None,
                "trace": _trace(state, "hitl_gate", "auto_bypass_non_hitl", t0),
            }

        decision_payload = interrupt(
            {
                "incident_id": state["incident_id"],
                "thread_id": state["thread_id"],
                "severity_level": state.get("severity_level"),
                "proposed_actions": state.get("proposed_actions", []),
            }
        )
        dec_label = (
            decision_payload.get("decision") if isinstance(decision_payload, dict) else "unknown"
        )
        return {
            "human_decision": dict(decision_payload) if isinstance(decision_payload, dict) else {},
            "trace": _trace(state, "hitl_gate", f"resumed decision={dec_label}", t0),
        }

    def execute_and_audit_node(state: CyberGraphState) -> CyberGraphState:
        t0 = time.perf_counter()
        events = [SecurityEvent.model_validate(e) for e in state.get("events", [])]
        proposed = [ContainmentAction.model_validate(a) for a in state.get("proposed_actions", [])]
        decision = state.get("human_decision")
        inc_id = state["incident_id"]
        thr_id = state["thread_id"]
        extracted_iocs = state.get("extracted_iocs", [])

        # Case A: Benign (no findings, no active IOCs)
        if not state.get("findings") and not extracted_iocs:
            summary = state.get("triage_brief", "")
            cites = [e.event_id for e in events[:3]]
            audit.append_entry(inc_id, thr_id, "incident_closed", "triage_agent", "closed_benign")
            return {
                "final_summary": summary,
                "citations": cites,
                "executed_actions": [],
                "status": "closed_benign",
                "trace": _trace(state, "execute_and_audit", "status=closed_benign", t0),
            }

        # Case B: Non-HITL alert (monitor_only / alert_soc)
        if decision is None and not any(a.requires_hitl for a in proposed):
            receipts = containment.execute_containment_actions(proposed)
            memory.record_confirmed_iocs(extracted_iocs, incident_id=inc_id)
            audit.append_entry(
                inc_id, thr_id, "incident_closed", "execute_and_audit", "monitored_non_hitl"
            )
            return {
                "executed_actions": receipts,
                "status": "monitored",
                "trace": _trace(state, "execute_and_audit", "status=monitored", t0),
            }

        # Case C: Resumed from HITL decision
        dec_type = str((decision or {}).get("decision", "reject"))
        reviewer = str((decision or {}).get("reviewer_id", "unknown"))
        rationale = str((decision or {}).get("rationale", ""))
        approved_ids = (decision or {}).get("approved_action_ids")

        if dec_type == "reject":
            audit.append_entry(
                inc_id,
                thr_id,
                "hitl_rejected",
                reviewer,
                f"rejected: {rationale[:200]}",
            )
            audit.append_entry(inc_id, thr_id, "incident_closed", reviewer, "status=rejected")
            return {
                "executed_actions": [],
                "status": "rejected",
                "trace": _trace(state, "execute_and_audit", f"rejected by {reviewer}", t0),
            }

        if approved_ids is not None:
            allowed_set = set(approved_ids)
            to_run = [a for a in proposed if a.action_id in allowed_set]
            final_status: IncidentStatus = (
                "mitigated" if len(to_run) == len(proposed) else "partially_mitigated"
            )
        else:
            to_run = proposed
            final_status = "mitigated"

        audit.append_entry(
            inc_id,
            thr_id,
            "hitl_approved",
            reviewer,
            f"approved={len(to_run)}/{len(proposed)} rationale={rationale[:200]}",
        )
        receipts = containment.execute_containment_actions(to_run)
        audit.append_entry(
            inc_id,
            thr_id,
            "containment_executed",
            "containment_adapter",
            f"executed={[r['action_id'] for r in receipts]}",
        )
        memory.record_confirmed_iocs(extracted_iocs, incident_id=inc_id)
        audit.append_entry(inc_id, thr_id, "incident_closed", reviewer, f"status={final_status}")
        return {
            "executed_actions": receipts,
            "status": final_status,
            "trace": _trace(
                state,
                "execute_and_audit",
                f"status={final_status} executed={len(receipts)}",
                t0,
            ),
        }

    def route_after_triage(state: CyberGraphState) -> str:
        if state.get("severity_level") == "LOW" and not state.get("extracted_iocs"):
            return "execute_and_audit"
        return "threat_hunter"

    def route_after_critic(state: CyberGraphState) -> str:
        if state.get("critic_passed", False):
            return "hitl_gate"
        if state.get("critic_attempts", 0) < MAX_CRITIC_RETRIES:
            return "response_planner"
        return "hitl_gate"

    builder: StateGraph[CyberGraphState] = StateGraph(CyberGraphState)
    builder.add_node("parse_and_detect", parse_and_detect_node)
    builder.add_node("triage_agent", triage_agent_node)
    builder.add_node("threat_hunter", threat_hunter_node)
    builder.add_node("response_planner", response_planner_node)
    builder.add_node("blind_critic", blind_critic_node)
    builder.add_node("hitl_gate", hitl_gate_node)
    builder.add_node("execute_and_audit", execute_and_audit_node)

    builder.add_edge(START, "parse_and_detect")
    builder.add_edge("parse_and_detect", "triage_agent")
    builder.add_conditional_edges(
        "triage_agent",
        route_after_triage,
        {"execute_and_audit": "execute_and_audit", "threat_hunter": "threat_hunter"},
    )
    builder.add_edge("threat_hunter", "response_planner")
    builder.add_edge("response_planner", "blind_critic")
    builder.add_conditional_edges(
        "blind_critic",
        route_after_critic,
        {"response_planner": "response_planner", "hitl_gate": "hitl_gate"},
    )
    builder.add_edge("hitl_gate", "execute_and_audit")
    builder.add_edge("execute_and_audit", END)
    return builder.compile(checkpointer=checkpointer)


def _state_to_response(state: CyberGraphState, is_interrupted: bool) -> IncidentResponse:
    findings = [DetectionFinding.model_validate(f) for f in state.get("findings", [])]
    chains = [AttackChain.model_validate(c) for c in state.get("attack_chains", [])]
    actions = [ContainmentAction.model_validate(a) for a in state.get("proposed_actions", [])]
    trace_items = [AgentStepTrace.model_validate(t) for t in state.get("trace", [])]
    status: IncidentStatus = (
        "pending_approval" if is_interrupted else state.get("status", "closed_benign")  # type: ignore[assignment]
    )
    level: SeverityLevel = state.get("severity_level", "LOW")  # type: ignore[assignment]
    return IncidentResponse(
        incident_id=str(state.get("incident_id", "")),
        thread_id=str(state.get("thread_id", "")),
        status=status,
        severity_score=float(state.get("severity_score", 0.0)),
        severity_level=level,
        mitre_techniques=sorted({f.mitre_id for f in findings}),
        findings=findings,
        attack_chains=chains,
        proposed_actions=actions,
        executed_actions=list(state.get("executed_actions", [])),
        summary=str(state.get("final_summary") or state.get("triage_brief") or ""),
        citations=list(state.get("citations", [])),
        critic_passed=bool(state.get("critic_passed", True)),
        degraded_mode=bool(state.get("degraded_mode", False)),
        unparsed_lines=int(state.get("unparsed_lines", 0)),
        redactions_applied=int(state.get("redactions_applied", 0)),
        memory_hits=dict(state.get("memory_hits", {})),
        trace=trace_items,
    )


def analyze_incident(
    raw_logs: str,
    log_type: str = "auto",
    source_name: str | None = None,
) -> IncidentResponse:
    """Run the 4-agent LangGraph pipeline over submitted security logs."""
    # Parse and redact secrets/PII once BEFORE checkpointing so raw secrets never hit SQLite
    events, unparsed, redactions = parsers.parse_logs(raw_logs, log_type=log_type)
    if not events:
        raise ValueError("No valid security log events parsed from payload")

    runtime = _get_runtime()
    incident_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
    thread_id = f"thr-{uuid.uuid4().hex[:12]}"
    config = {"configurable": {"thread_id": thread_id}}

    initial: CyberGraphState = {
        "incident_id": incident_id,
        "thread_id": thread_id,
        "started_at": time.monotonic(),
        "log_type": log_type,
        "events": [e.model_dump() for e in events],
        "unparsed_lines": unparsed,
        "redactions_applied": redactions,
        "critic_attempts": 0,
        "critic_violations": [],
        "critic_passed": True,
        "degraded_mode": False,
        "trace": [],
    }
    try:
        result = runtime.graph.invoke(initial, config=config)
        runtime.known_threads.add(thread_id)
        is_interrupted = "__interrupt__" in result
        if is_interrupted:
            runtime.audit.append_entry(
                incident_id=incident_id,
                thread_id=thread_id,
                event_type="hitl_paused",
                actor="hitl_gate",
                details=(
                    f"source={source_name or 'api'} "
                    f"actions={len(result.get('proposed_actions', []))}"
                ),
            )
        return _state_to_response(result, is_interrupted=is_interrupted)
    except (ValueError, parsers.EventLimitExceededError):
        raise
    except sqlite3.Error as exc:
        raise StorageUnavailableError("Persistence store unavailable") from exc


def get_incident(thread_id: str) -> IncidentResponse:
    """Fetch the current checkpointed state of an incident by `thread_id`."""
    runtime = _get_runtime()
    config = {"configurable": {"thread_id": thread_id}}
    try:
        snapshot = runtime.graph.get_state(config)
    except sqlite3.Error as exc:
        raise StorageUnavailableError("Checkpoint store unavailable") from exc
    if not snapshot or not snapshot.values:
        raise IncidentNotFoundError(f"Unknown incident thread_id '{thread_id}'")
    is_interrupted = bool(snapshot.next)
    return _state_to_response(snapshot.values, is_interrupted=is_interrupted)


def decide_incident(thread_id: str, decision: DecisionRequest) -> IncidentResponse:
    """Resume a checkpointed LangGraph incident paused at `hitl_gate`."""
    runtime = _get_runtime()
    config = {"configurable": {"thread_id": thread_id}}
    try:
        snapshot = runtime.graph.get_state(config)
    except sqlite3.Error as exc:
        raise StorageUnavailableError("Checkpoint store unavailable") from exc
    if not snapshot or not snapshot.values:
        raise IncidentNotFoundError(f"Unknown incident thread_id '{thread_id}'")
    if not snapshot.next:
        raise IncidentAlreadyResolvedError(f"Incident '{thread_id}' is already resolved")

    if decision.decision == "approve" and decision.approved_action_ids is not None:
        if not decision.approved_action_ids:
            raise ValueError("approved_action_ids must not be empty when decision is 'approve'")
        valid_ids = {
            str(a.get("action_id", ""))
            for a in snapshot.values.get("proposed_actions", [])
            if a.get("action_id")
        }
        unknown = [aid for aid in decision.approved_action_ids if aid not in valid_ids]
        if unknown:
            raise ValueError(f"Unknown action_id(s) in approved_action_ids: {unknown}")

    try:
        result = runtime.graph.invoke(
            Command(resume=decision.model_dump()),
            config=config,
        )
        return _state_to_response(result, is_interrupted="__interrupt__" in result)
    except sqlite3.Error as exc:
        raise StorageUnavailableError("Persistence store unavailable") from exc
