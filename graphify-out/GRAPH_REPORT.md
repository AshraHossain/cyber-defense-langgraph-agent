# Graph Report - cyber-defense-langgraph-agent  (2026-12-28)

## Corpus Check
- 33 files · ~21,707 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 428 nodes · 833 edges · 20 communities (12 shown, 3 thin omitted)
- Extraction: 90% EXTRACTED · 10% INFERRED · 0% AMBIGUOUS · INFERRED: 81 edges (avg confidence: 0.92)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- Correlation & BFS Threat Hunting
- LangGraph HITL Orchestration
- Governance, Specs & Architecture
- Log Parsers & Threat Detection
- Gemini Adapter & Blind Critic
- SHA-256 Audit Ledger
- Containment Simulator & Schemas
- FastAPI Edge & Security Middleware
- Scoped Rules & Agent Skills
- 20-Case SOC Eval Harness
- Incidents HTTP Router
- Audit & IOC HTTP Router
- Severity Level Enum
- FastAPI Request Type
- Package Metadata

## God Nodes (most connected - your core abstractions)
1. `parse_logs()` - 20 edges
2. `detect_threats()` - 15 edges
3. `AuditLedger` - 15 edges
4. `_compile_graph()` - 15 edges
5. `analyze_incident()` - 14 edges
6. `DetectionFinding` - 13 edges
7. `sanitize_log_text()` - 13 edges
8. `decide_incident()` - 13 edges
9. `AGENTS.md (Portable Agent Instructions)` - 13 edges
10. `SecurityEvent` - 12 edges

## Surprising Connections (you probably didn't know these)
- `test_analyze_and_decision_request_validation()` --uses--> `DecisionRequest`  [INFERRED]
  tests/test_schemas.py → app/models/schemas.py
- `test_gemini_retry_policy_and_untrusted_context_isolation()` --uses--> `DetectionFinding`  [INFERRED]
  tests/test_services.py → app/models/schemas.py
- `test_gemini_retry_policy_and_untrusted_context_isolation()` --uses--> `SecurityEvent`  [INFERRED]
  tests/test_services.py → app/models/schemas.py
- `test_audit_ledger_hash_chain_and_tamper_detection()` --uses--> `AuditLedger`  [INFERRED]
  tests/test_services.py → app/services/audit.py
- `Service Layer Rules (.claude)` --mirrors--> `Service Layer Rules (.agents)`  [INFERRED]
  .claude/rules/services.md → .agents/rules/services.md

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Layered Architecture Invariants (Routers -> Services -> Core -> Frozen DTOs)** — agents_rules_routers_thin_http_orchestration, agents_rules_services_offline_determinism, agents_rules_core_pure_deterministic_core, agents_rules_models_and_tests_frozen_dtos [INFERRED 0.95]
- **HITL Containment, Audit & IOC Hygiene Lifecycle** — agents_skills_add_detection_rule_skill_containment_simulation, agents_rules_services_mandatory_hitl, agents_skills_hitl_incident_runbook_skill_runbook, agents_skills_hitl_incident_runbook_skill_sha256_audit_chain, agents_skills_hitl_incident_runbook_skill_ioc_memory_hygiene [INFERRED 0.95]
- **Offline-First CI Verification Gate (make check)** — agents_rules_models_and_tests_offline_tdd, agents_rules_services_offline_determinism, agents_skills_add_detection_rule_skill_tdd_procedure, github_workflows_ci_check_job [INFERRED 0.95]
- **4-Agent Deterministic + HITL Runtime Architecture** — planning_pure_deterministic_core, planning_four_agent_stategraph, planning_sqlitesaver_checkpointer, planning_sqlite_incident_memory, planning_sha256_audit_ledger, planning_gemini_adapter [EXTRACTED 1.00]
- **Defense-in-Depth Security Controls** — security_indirect_prompt_injection, security_log_flooding_evasion, security_auth_and_role_separation, security_rate_limit_and_mime, security_unapproved_containment_mitigation, security_audit_tampering_mitigation, security_bounded_budgets_degradation [EXTRACTED 1.00]
- **Portable Multi-Agent Governance Harness** — agents_agents_md, claude_claude_md, gemini_gemini_md, planning_planning_md, security_security_md, task_task_md [EXTRACTED 1.00]

## Communities (20 total, 3 thin omitted)

### Community 0 - "Correlation & BFS Threat Hunting"
Cohesion: 0.06
Nodes (54): build_attack_chains(), _event_entities(), hunt_related_events(), Pure deterministic attack-chain correlator and bounded multi-hop BFS threat…, Group findings sharing an IOC/actor key into ordered kill-chain stages (pure)., Bounded deterministic BFS pivot across batch events via shared…, _add_finding(), Pure deterministic threat detection, MITRE ATT&CK attribution, and CVSS-style… (+46 more)

### Community 1 - "LangGraph HITL Orchestration"
Cohesion: 0.07
Nodes (51): DecisionRequest, Human-in-the-loop approval or rejection decision for a paused incident., analyze_incident(), CyberGraphState, decide_incident(), get_audit_ledger(), get_checkpointer_mode(), get_incident() (+43 more)

### Community 2 - "Governance, Specs & Architecture"
Cohesion: 0.08
Nodes (47): AGENTS.md (Portable Agent Instructions), Mandatory HITL & Fail-Safe Degradation, Offline-First Testing Policy, Pure Deterministic Core Rules (.agents), Pure Deterministic Core (app/core/), Deterministic SecOps Authority, Single Frozen Schema Source Invariant, Thin Routers & Isolated SDKs Boundary (+39 more)

### Community 3 - "Log Parsers & Threat Detection"
Cohesion: 0.11
Nodes (38): detect_threats(), SeverityLevel, Compute Shannon entropy (bits per character) for DNS tunneling detection., Map deterministic 0.0-10.0 score to SeverityLevel., Run deterministic detection rules and compute overall severity score (pure)., score_to_level(), shannon_entropy(), EventLimitExceededError (+30 more)

### Community 4 - "Gemini Adapter & Blind Critic"
Cohesion: 0.10
Nodes (31): blind_critique(), _call_with_retry(), _create_live_client(), draft_playbook_summary(), _format_events_block(), _generate_text(), _invoke(), _get_live_api_key() (+23 more)

### Community 5 - "SHA-256 Audit Ledger"
Cohesion: 0.08
Nodes (24): AuditLedger, compute_entry_hash(), AuditEntry, AuditVerifyResponse, Return ordered audit entries, optionally filtered by `incident_id`., Recompute every SHA-256 link in the audit log to detect any tampering., Clear audit rows (used by offline test fixtures)., Pure canonical JSON SHA-256 hash chaining helper for an audit entry. (+16 more)

### Community 6 - "Containment Simulator & Schemas"
Cohesion: 0.10
Nodes (27): ActionType, _estimate_disruption(), plan_and_simulate_containment(), _add(), ContainmentAction, DetectionFinding, SecurityEvent, Pure Simulate-Before-Commit containment planner and blast-radius calculator. (+19 more)

### Community 7 - "FastAPI Edge & Security Middleware"
Cohesion: 0.11
Nodes (26): _check_auth(), _check_rate_limit(), _extract_token(), health(), get, Request, FastAPI entrypoint with edge auth, approver separation, rate limiting, and…, Open readiness probe reporting execution modes (never exposes secrets). (+18 more)

### Community 8 - "Scoped Rules & Agent Skills"
Cohesion: 0.11
Nodes (25): Schemas & Testing Rules (.agents), Frozen Pydantic DTOs (app/models/schemas.py), Offline-First TDD & Coverage Gate, Router Layer Rules (.agents), Thin HTTP Orchestration (app/routers/), Bounded Reliability & Fail-Safe Degradation, Service Layer Rules (.agents), Mandatory HITL Gate (LangGraph interrupt & SqliteSaver) (+17 more)

### Community 9 - "20-Case SOC Eval Harness"
Cohesion: 0.12
Nodes (22): _build_cases(), compute_classification_metrics(), EvalCase, _load_scenario(), main(), Any, Path, 20-case golden & adversarial SOC evaluation harness (offline CI & --live… (+14 more)

### Community 10 - "Incidents HTTP Router"
Cohesion: 0.15
Nodes (16): analyze(), decide_incident(), get_incident(), DecisionRequest, get, IncidentResponse, Thin HTTP router for incident log analysis and HITL decision resume., Retrieve the current checkpointed state of an incident. (+8 more)

### Community 11 - "Audit & IOC HTTP Router"
Cohesion: 0.20
Nodes (11): list_audit(), list_iocs(), AuditEntry, AuditVerifyResponse, get, IOCRecord, Thin HTTP router for tamper-evident audit ledger and confirmed IOC memory., Return hash-chained audit ledger entries. (+3 more)

## Knowledge Gaps
- **4 isolated node(s):** `cyber-defense-langgraph-agent`, `GitHub Actions CI Workflow`, `Incident & Audit HTTP API Surface`, `Containerized Runtime (Docker)`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 159 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `AuditLedger` connect `SHA-256 Audit Ledger` to `Correlation & BFS Threat Hunting`, `LangGraph HITL Orchestration`?**
  _High betweenness centrality (0.059) - this node is a cross-community bridge._
- **Why does `parse_logs()` connect `Log Parsers & Threat Detection` to `LangGraph HITL Orchestration`, `Containment Simulator & Schemas`?**
  _High betweenness centrality (0.034) - this node is a cross-community bridge._
- **Are the 2 inferred relationships involving `detect_threats()` (e.g. with `DetectionFinding` and `SecurityEvent`) actually correct?**
  _`detect_threats()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Are the 4 inferred relationships involving `AuditLedger` (e.g. with `_compile_graph()` and `get_audit_ledger()`) actually correct?**
  _`AuditLedger` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Are the 10 inferred relationships involving `_compile_graph()` (e.g. with `AuditLedger` and `blind_critic_node()`) actually correct?**
  _`_compile_graph()` has 10 INFERRED edges - model-reasoned connections that need verification._
- **What connects `cyber-defense-langgraph-agent`, `GitHub Actions CI Workflow`, `Incident & Audit HTTP API Surface` to the rest of the system?**
  _4 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Correlation & BFS Threat Hunting` be split into smaller, more focused modules?**
  _Cohesion score 0.05541346973572037 - nodes in this community are weakly interconnected._