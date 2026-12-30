# Graph Report - cyber-defense-langgraph-agent  (2026-12-29)

## Corpus Check
- 4 files · ~21,775 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 446 nodes · 866 edges · 21 communities (13 shown, 3 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 82 edges (avg confidence: 0.92)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- Correlation, BFS Hunt & Schemas
- LangGraph HITL Orchestration
- Threat Detection & Attack Chains
- Governance, Specs & Architecture
- Gemini Adapter & Log Sanitization
- Containment Simulator & Actions
- SHA-256 Audit Ledger
- Scoped Rules & Agent Skills
- FastAPI Edge & Security Middleware
- 20-Case SOC Eval Harness
- CI Pipeline, Docker & README Docs
- Incidents HTTP Router
- Audit & IOC HTTP Router
- Severity Level Enum
- FastAPI Request Type
- Package Metadata

## God Nodes (most connected - your core abstractions)
1. `parse_logs()` - 20 edges
2. `AuditLedger` - 15 edges
3. `detect_threats()` - 15 edges
4. `_compile_graph()` - 15 edges
5. `analyze_incident()` - 14 edges
6. `DetectionFinding` - 13 edges
7. `decide_incident()` - 13 edges
8. `sanitize_log_text()` - 13 edges
9. `Pure Deterministic SecOps Core (app/core/)` - 13 edges
10. `AGENTS.md (Portable Agent Instructions)` - 13 edges

## Surprising Connections (you probably didn't know these)
- `test_gemini_retry_policy_and_untrusted_context_isolation()` --uses--> `DetectionFinding`  [INFERRED]
  tests/test_services.py → app/models/schemas.py
- `test_gemini_retry_policy_and_untrusted_context_isolation()` --uses--> `SecurityEvent`  [INFERRED]
  tests/test_services.py → app/models/schemas.py
- `test_attack_pauses_at_hitl_and_resumes_on_approve_and_updates_memory()` --uses--> `DecisionRequest`  [INFERRED]
  tests/test_graph_hitl.py → app/models/schemas.py
- `test_partial_approval_and_rejection_preserve_memory_hygiene()` --uses--> `DecisionRequest`  [INFERRED]
  tests/test_graph_hitl.py → app/models/schemas.py
- `test_audit_ledger_hash_chain_and_tamper_detection()` --uses--> `AuditLedger`  [INFERRED]
  tests/test_services.py → app/services/audit.py

## Import Cycles
- None detected.

## Hyperedges (group relationships)
- **Portable Multi-Agent Governance Harness** — agents_agents_md, claude_claude_md, gemini_gemini_md, planning_planning_md, security_security_md, task_task_md [EXTRACTED 1.00]
- **4-Agent Deterministic + HITL Runtime Architecture** — planning_pure_deterministic_core, planning_four_agent_stategraph, planning_sqlitesaver_checkpointer, planning_sqlite_incident_memory, planning_sha256_audit_ledger, planning_gemini_adapter [EXTRACTED 1.00]
- **Defense-in-Depth Security Controls** — security_indirect_prompt_injection, security_log_flooding_evasion, security_auth_and_role_separation, security_rate_limit_and_mime, security_unapproved_containment_mitigation, security_audit_tampering_mitigation, security_bounded_budgets_degradation [EXTRACTED 1.00]
- **Layered Architecture Invariants (Routers -> Services -> Core -> Frozen DTOs)** — agents_rules_routers_thin_http_orchestration, agents_rules_services_offline_determinism, agents_rules_core_pure_deterministic_core, agents_rules_models_and_tests_frozen_dtos [INFERRED 0.95]
- **HITL Containment, Audit & IOC Hygiene Lifecycle** — agents_skills_add_detection_rule_skill_containment_simulation, agents_rules_services_mandatory_hitl, agents_skills_hitl_incident_runbook_skill_runbook, agents_skills_hitl_incident_runbook_skill_sha256_audit_chain, agents_skills_hitl_incident_runbook_skill_ioc_memory_hygiene [INFERRED 0.95]
- **Offline-First CI Verification Gate (make check)** — agents_rules_models_and_tests_offline_tdd, agents_rules_services_offline_determinism, agents_skills_add_detection_rule_skill_tdd_procedure, github_workflows_ci_check_job [INFERRED 0.95]
- **CI Check & Docker Smoke Verification Pipeline** — github_workflows_ci_check_job, github_workflows_ci_uv_setup, github_workflows_ci_make_check_gate, github_workflows_ci_docker_smoke_test, readme_endpoint_probes [EXTRACTED 1.00]
- **End-to-End Deterministic Core, LangGraph HITL & Edge Security Pipeline** — readme_edge_security_audit, readme_endpoint_incidents, planning_pure_deterministic_core, readme_langgraph_stategraph, readme_anti_injection_blind_critic [EXTRACTED 1.00]
- **Verification, Knowledge Graph & Governance Artifacts** — readme_eval_scorecard_offline, readme_eval_scorecard_live_gemini, readme_knowledge_graph_links, readme_governance_docs, readme_mit_license [EXTRACTED 1.00]

## Communities (21 total, 3 thin omitted)

### Community 0 - "Correlation, BFS Hunt & Schemas"
Cohesion: 0.06
Nodes (52): _event_entities(), hunt_related_events(), Pure deterministic attack-chain correlator and bounded multi-hop BFS threat…, Bounded deterministic BFS pivot across batch events via shared…, AgentStepTrace, AnalyzeRequest, AttackChain, AuditEntry (+44 more)

### Community 1 - "LangGraph HITL Orchestration"
Cohesion: 0.08
Nodes (45): Open readiness probe reporting execution modes (never exposes secrets)., readyz(), analyze_incident(), CyberGraphState, decide_incident(), get_audit_ledger(), get_checkpointer_mode(), get_incident() (+37 more)

### Community 2 - "Threat Detection & Attack Chains"
Cohesion: 0.10
Nodes (40): build_attack_chains(), Group findings sharing an IOC/actor key into ordered kill-chain stages (pure)., _add_finding(), detect_threats(), SeverityLevel, Pure deterministic threat detection, MITRE ATT&CK attribution, and CVSS-style…, Compute Shannon entropy (bits per character) for DNS tunneling detection., Map deterministic 0.0-10.0 score to SeverityLevel. (+32 more)

### Community 3 - "Governance, Specs & Architecture"
Cohesion: 0.09
Nodes (43): AGENTS.md (Portable Agent Instructions), Mandatory HITL & Fail-Safe Degradation, Offline-First Testing Policy, Single Frozen Schema Source Invariant, Thin Routers & Isolated SDKs Boundary, Approver Auth Token Gate, CLAUDE.md (Claude Code Instructions), 20-Case Golden & Adversarial Eval Harness (app/eval.py) (+35 more)

### Community 4 - "Gemini Adapter & Log Sanitization"
Cohesion: 0.10
Nodes (33): Neutralize prompt-injection XML boundary tags and strip control characters., sanitize_log_text(), blind_critique(), _call_with_retry(), _create_live_client(), draft_playbook_summary(), _format_events_block(), _generate_text() (+25 more)

### Community 5 - "Containment Simulator & Actions"
Cohesion: 0.08
Nodes (33): ActionType, _estimate_disruption(), plan_and_simulate_containment(), _add(), ContainmentAction, DetectionFinding, SecurityEvent, Pure Simulate-Before-Commit containment planner and blast-radius calculator. (+25 more)

### Community 6 - "SHA-256 Audit Ledger"
Cohesion: 0.08
Nodes (24): AuditLedger, compute_entry_hash(), AuditEntry, AuditVerifyResponse, Return ordered audit entries, optionally filtered by `incident_id`., Recompute every SHA-256 link in the audit log to detect any tampering., Clear audit rows (used by offline test fixtures)., Pure canonical JSON SHA-256 hash chaining helper for an audit entry. (+16 more)

### Community 7 - "Scoped Rules & Agent Skills"
Cohesion: 0.11
Nodes (27): Pure Deterministic Core Rules (.agents), Pure Deterministic Core (app/core/), Deterministic SecOps Authority, Schemas & Testing Rules (.agents), Frozen Pydantic DTOs (app/models/schemas.py), Offline-First TDD & Coverage Gate, Router Layer Rules (.agents), Thin HTTP Orchestration (app/routers/) (+19 more)

### Community 8 - "FastAPI Edge & Security Middleware"
Cohesion: 0.12
Nodes (24): _check_auth(), _check_rate_limit(), _extract_token(), health(), get, Request, FastAPI entrypoint with edge auth, approver separation, rate limiting, and…, Clear the sliding-window rate limiter (used by test fixtures). (+16 more)

### Community 9 - "20-Case SOC Eval Harness"
Cohesion: 0.12
Nodes (22): _build_cases(), compute_classification_metrics(), EvalCase, _load_scenario(), main(), Any, Path, 20-case golden & adversarial SOC evaluation harness (offline CI & --live… (+14 more)

### Community 10 - "CI Pipeline, Docker & README Docs"
Cohesion: 0.16
Nodes (20): CI check Job (ubuntu-latest), CI Docker Build & /health /readyz Smoke Test, CI make check Gate (Ruff Lint/Format Gate, >=80% Coverage, 20-Case SOC Eval), uv & Python 3.12 Dependency Sync, CI GitHub Actions Workflow, Anti-Injection Guardrails, Blind Critic & Fail-Safe Degradation, API Reference & Auth Scopes, FastAPI Edge Security & SHA-256 Tamper-Evident Audit Ledger (+12 more)

### Community 11 - "Incidents HTTP Router"
Cohesion: 0.15
Nodes (16): analyze(), decide_incident(), get_incident(), DecisionRequest, get, IncidentResponse, Thin HTTP router for incident log analysis and HITL decision resume., Retrieve the current checkpointed state of an incident. (+8 more)

### Community 12 - "Audit & IOC HTTP Router"
Cohesion: 0.20
Nodes (11): list_audit(), list_iocs(), AuditEntry, AuditVerifyResponse, get, IOCRecord, Thin HTTP router for tamper-evident audit ledger and confirmed IOC memory., Return hash-chained audit ledger entries. (+3 more)

## Knowledge Gaps
- **6 isolated node(s):** `cyber-defense-langgraph-agent`, `Incident & Audit HTTP API Surface`, `Containerized Runtime (Docker)`, `Governance & Design Docs (AGENTS.md, CLAUDE.md, GEMINI.md, PLANNING.md, SECURITY.md, TASK.md, Design Spec)`, `Knowledge Graph Links (graphify-out/GRAPH_REPORT.md, graph.json, graph.html)` (+1 more)
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 161 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `AuditLedger` connect `SHA-256 Audit Ledger` to `Correlation, BFS Hunt & Schemas`, `LangGraph HITL Orchestration`?**
  _High betweenness centrality (0.055) - this node is a cross-community bridge._
- **Why does `parse_logs()` connect `Threat Detection & Attack Chains` to `LangGraph HITL Orchestration`, `Containment Simulator & Actions`?**
  _High betweenness centrality (0.031) - this node is a cross-community bridge._
- **Are the 4 inferred relationships involving `AuditLedger` (e.g. with `_compile_graph()` and `get_audit_ledger()`) actually correct?**
  _`AuditLedger` has 4 INFERRED edges - model-reasoned connections that need verification._
- **Are the 2 inferred relationships involving `detect_threats()` (e.g. with `DetectionFinding` and `SecurityEvent`) actually correct?**
  _`detect_threats()` has 2 INFERRED edges - model-reasoned connections that need verification._
- **Are the 10 inferred relationships involving `_compile_graph()` (e.g. with `AuditLedger` and `blind_critic_node()`) actually correct?**
  _`_compile_graph()` has 10 INFERRED edges - model-reasoned connections that need verification._
- **What connects `cyber-defense-langgraph-agent`, `Incident & Audit HTTP API Surface`, `Containerized Runtime (Docker)` to the rest of the system?**
  _6 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Correlation, BFS Hunt & Schemas` be split into smaller, more focused modules?**
  _Cohesion score 0.05827505827505827 - nodes in this community are weakly interconnected._