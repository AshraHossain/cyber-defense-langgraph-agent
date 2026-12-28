"""Frozen Pydantic DTOs for the AI Cyber-Defense Multi-Agent System."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
IncidentStatus = Literal[
    "closed_benign",
    "monitored",
    "pending_approval",
    "mitigated",
    "partially_mitigated",
    "rejected",
]
LogType = Literal["auto", "ssh", "waf", "cloudtrail", "dns"]
ActionType = Literal[
    "block_ip",
    "revoke_session",
    "quarantine_iam_key",
    "isolate_host",
    "monitor_only",
    "alert_soc",
]
DisruptionRisk = Literal["LOW", "MEDIUM", "HIGH"]


class SecurityEvent(BaseModel):
    """Normalized, secret-redacted security log event."""

    model_config = ConfigDict(frozen=True)

    event_id: str = Field(..., min_length=1, max_length=32)
    timestamp: str = Field(default="", max_length=64)
    source_type: Literal["ssh", "waf", "cloudtrail", "dns"]
    src_ip: str = Field(default="", max_length=64)
    dst_host: str = Field(default="", max_length=128)
    principal: str = Field(default="", max_length=128)
    action: str = Field(default="", max_length=128)
    status: str = Field(default="", max_length=64)
    raw_excerpt: str = Field(..., max_length=1000)
    bytes_out: int = Field(default=0, ge=0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class DetectionFinding(BaseModel):
    """Deterministic threat detection rule hit with MITRE ATT&CK attribution."""

    model_config = ConfigDict(frozen=True)

    finding_id: str = Field(..., min_length=1, max_length=32)
    rule_id: str = Field(..., min_length=1, max_length=64)
    mitre_id: str = Field(..., min_length=1, max_length=32)
    tactic: str = Field(..., min_length=1, max_length=64)
    severity_score: float = Field(..., ge=0.0, le=10.0)
    severity_level: SeverityLevel
    summary: str = Field(..., min_length=1, max_length=512)
    evidence_event_ids: list[str] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)


class AttackChain(BaseModel):
    """Correlated multi-stage attack progression across normalized events."""

    model_config = ConfigDict(frozen=True)

    chain_id: str = Field(..., min_length=1, max_length=32)
    actor_key: str = Field(..., min_length=1, max_length=128)
    stages: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    event_ids: list[str] = Field(default_factory=list)


class ContainmentAction(BaseModel):
    """Simulated containment action with blast-radius estimate and rollback plan."""

    model_config = ConfigDict(frozen=True)

    action_id: str = Field(..., min_length=1, max_length=32)
    action_type: ActionType
    target: str = Field(..., min_length=1, max_length=128)
    rationale: str = Field(..., min_length=1, max_length=512)
    affected_hosts: list[str] = Field(default_factory=list)
    affected_principals: list[str] = Field(default_factory=list)
    service_disruption_risk: DisruptionRisk = "LOW"
    reversible: bool = True
    rollback_command: str = Field(..., min_length=1, max_length=256)
    requires_hitl: bool = True


class AgentStepTrace(BaseModel):
    """Immutable LangGraph node execution telemetry entry."""

    model_config = ConfigDict(frozen=True)

    node: str = Field(..., min_length=1, max_length=64)
    detail: str = Field(..., max_length=512)
    elapsed_ms: float = Field(..., ge=0.0)


class AnalyzeRequest(BaseModel):
    """JSON request payload for batch log threat analysis."""

    model_config = ConfigDict(frozen=True)

    logs: str = Field(..., min_length=1, max_length=5_242_880)
    log_type: LogType = "auto"
    source_name: str | None = Field(default=None, max_length=128)


class DecisionRequest(BaseModel):
    """Human-in-the-loop approval or rejection decision for a paused incident."""

    model_config = ConfigDict(frozen=True)

    decision: Literal["approve", "reject"]
    reviewer_id: str = Field(..., min_length=1, max_length=128)
    rationale: str = Field(..., min_length=1, max_length=1000)
    approved_action_ids: list[str] | None = None


class IncidentResponse(BaseModel):
    """Structured incident triage, correlation, containment, and HITL response."""

    model_config = ConfigDict(frozen=True)

    incident_id: str = Field(..., min_length=1, max_length=64)
    thread_id: str = Field(..., min_length=1, max_length=64)
    status: IncidentStatus
    severity_score: float = Field(..., ge=0.0, le=10.0)
    severity_level: SeverityLevel
    mitre_techniques: list[str] = Field(default_factory=list)
    findings: list[DetectionFinding] = Field(default_factory=list)
    attack_chains: list[AttackChain] = Field(default_factory=list)
    proposed_actions: list[ContainmentAction] = Field(default_factory=list)
    executed_actions: list[dict[str, Any]] = Field(default_factory=list)
    summary: str = ""
    citations: list[str] = Field(default_factory=list)
    critic_passed: bool = True
    degraded_mode: bool = False
    unparsed_lines: int = Field(default=0, ge=0)
    redactions_applied: int = Field(default=0, ge=0)
    memory_hits: dict[str, int] = Field(default_factory=dict)
    trace: list[AgentStepTrace] = Field(default_factory=list)


class AuditEntry(BaseModel):
    """Tamper-evident SHA-256 hash-chained audit ledger record."""

    model_config = ConfigDict(frozen=True)

    seq: int = Field(..., ge=1)
    timestamp: str
    incident_id: str
    thread_id: str
    event_type: str
    actor: str
    details: str
    prev_hash: str
    entry_hash: str


class AuditVerifyResponse(BaseModel):
    """Result of full SHA-256 audit hash-chain verification."""

    model_config = ConfigDict(frozen=True)

    valid: bool
    entries: int = Field(..., ge=0)
    broken_at_seq: int | None = None


class IOCRecord(BaseModel):
    """Persisted confirmed Indicator of Compromise in SQLite Incident Memory."""

    model_config = ConfigDict(frozen=True)

    ioc: str
    ioc_type: str
    seen_count: int = Field(..., ge=1)
    last_incident_id: str
    last_seen_at: str
