# Graph Report - cyber-defense-langgraph-agent  (2026-12-27)

## Corpus Check
- Corpus is ~20,409 words - fits in a single context window. You may not need a graph.

## Summary
- 309 nodes · 690 edges · 15 communities (9 shown, 1 thin omitted)
- Extraction: 87% EXTRACTED · 13% INFERRED · 0% AMBIGUOUS · INFERRED: 91 edges (avg confidence: 0.93)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- Audit & Incidents
- Correlator & Detector
- Containment & Gemini
- Graph & Main
- Eval & Main
- Graph & Memory
- Gemini & Parsers
- Audit
- Main
- Pyproject

## God Nodes (most connected - your core abstractions)
1. `SecurityEvent` - 29 edges
2. `DetectionFinding` - 21 edges
3. `ContainmentAction` - 21 edges
4. `_compile_graph()` - 19 edges
5. `parse_logs()` - 17 edges
6. `AuditLedger` - 17 edges
7. `IncidentMemoryStore` - 17 edges
8. `detect_threats()` - 15 edges
9. `IncidentResponse` - 14 edges
10. `run_evaluation()` - 13 edges

## Surprising Connections (you probably didn't know these)
- `test_security_event_and_finding_are_frozen()` --uses--> `SecurityEvent`  [INFERRED]
  tests/test_schemas.py → app/models/schemas.py
- `test_security_event_and_finding_are_frozen()` --uses--> `DetectionFinding`  [INFERRED]
  tests/test_schemas.py → app/models/schemas.py
- `test_gemini_retry_policy_and_untrusted_context_isolation()` --uses--> `DetectionFinding`  [INFERRED]
  tests/test_services.py → app/models/schemas.py
- `test_incident_response_and_audit_schemas()` --uses--> `ContainmentAction`  [INFERRED]
  tests/test_schemas.py → app/models/schemas.py
- `test_attack_pauses_at_hitl_and_resumes_on_approve_and_updates_memory()` --uses--> `DecisionRequest`  [INFERRED]
  tests/test_graph_hitl.py → app/models/schemas.py

## Import Cycles
- None detected.

## Communities (15 total, 1 thin omitted)

### Community 0 - "Audit & Incidents"
Cohesion: 0.07
Nodes (47): AgentStepTrace, AnalyzeRequest, AttackChain, AuditEntry, AuditVerifyResponse, DecisionRequest, IncidentResponse, IOCRecord (+39 more)

### Community 1 - "Correlator & Detector"
Cohesion: 0.09
Nodes (42): ActionType, build_attack_chains(), _event_entities(), hunt_related_events(), Pure deterministic attack-chain correlator and bounded multi-hop BFS threat…, Group findings sharing an IOC/actor key into ordered kill-chain stages (pure)., Bounded deterministic BFS pivot across batch events via shared…, _add_finding() (+34 more)

### Community 2 - "Containment & Gemini"
Cohesion: 0.08
Nodes (38): ContainmentAction, Normalized, secret-redacted security log event., Simulated containment action with blast-radius estimate and rollback plan., SecurityEvent, execute_containment_actions(), Any, Isolated dry-run / mock ContainmentAdapter for approved SecOps actions., Execute approved containment actions via the safe deterministic mock adapter. (+30 more)

### Community 3 - "Graph & Main"
Cohesion: 0.09
Nodes (38): Open readiness probe reporting execution modes (never exposes secrets)., readyz(), analyze_incident(), CyberGraphState, decide_incident(), get_audit_ledger(), get_checkpointer_mode(), get_incident() (+30 more)

### Community 4 - "Eval & Main"
Cohesion: 0.09
Nodes (34): _build_cases(), compute_classification_metrics(), EvalCase, _load_scenario(), main(), Any, Path, 20-case golden & adversarial SOC evaluation harness (offline CI & --live… (+26 more)

### Community 5 - "Graph & Memory"
Cohesion: 0.09
Nodes (20): _compile_graph(), blind_critic_node(), execute_and_audit_node(), hitl_gate_node(), parse_and_detect_node(), response_planner_node(), threat_hunter_node(), triage_agent_node() (+12 more)

### Community 6 - "Gemini & Parsers"
Cohesion: 0.17
Nodes (18): EventLimitExceededError, _parse_cloudtrail_obj(), _parse_single_line(), Any, ValueError, Pure deterministic multi-format security log parsers with secret/PII redaction., Raised when a log submission exceeds MAX_EVENTS_PER_REQUEST (fail-closed)., Neutralize prompt-injection XML boundary tags and strip control characters. (+10 more)

### Community 7 - "Audit"
Cohesion: 0.16
Nodes (8): AuditLedger, compute_entry_hash(), Return ordered audit entries, optionally filtered by `incident_id`., Recompute every SHA-256 link in the audit log to detect any tampering., Clear audit rows (used by offline test fixtures)., Pure SHA-256 hash chaining helper for an audit entry., Append-only SQLite audit log linked via SHA-256 hash chains., Append a cryptographically chained lifecycle event to the audit ledger.

### Community 8 - "Main"
Cohesion: 0.22
Nodes (12): _check_auth(), _check_rate_limit(), _extract_token(), health(), get, Request, FastAPI entrypoint with edge auth, approver separation, rate limiting, and…, Enforce constant-time token auth with optional separate approver token on… (+4 more)

## Knowledge Gaps
- **1 isolated node(s):** `cyber-defense-langgraph-agent`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 131 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **1 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `SecurityEvent` connect `Containment & Gemini` to `Audit & Incidents`, `Correlator & Detector`, `Graph & Main`, `Graph & Memory`, `Gemini & Parsers`?**
  _High betweenness centrality (0.108) - this node is a cross-community bridge._
- **Why does `IncidentMemoryStore` connect `Graph & Memory` to `Audit & Incidents`, `Containment & Gemini`, `Graph & Main`?**
  _High betweenness centrality (0.080) - this node is a cross-community bridge._
- **Why does `AuditLedger` connect `Audit` to `Audit & Incidents`, `Containment & Gemini`, `Graph & Main`, `Graph & Memory`?**
  _High betweenness centrality (0.068) - this node is a cross-community bridge._
- **Are the 15 inferred relationships involving `SecurityEvent` (e.g. with `_event_entities()` and `hunt_related_events()`) actually correct?**
  _`SecurityEvent` has 15 INFERRED edges - model-reasoned connections that need verification._
- **Are the 10 inferred relationships involving `DetectionFinding` (e.g. with `build_attack_chains()` and `hunt_related_events()`) actually correct?**
  _`DetectionFinding` has 10 INFERRED edges - model-reasoned connections that need verification._
- **Are the 9 inferred relationships involving `ContainmentAction` (e.g. with `build_deterministic_summary()` and `verify_incident_output()`) actually correct?**
  _`ContainmentAction` has 9 INFERRED edges - model-reasoned connections that need verification._
- **Are the 15 inferred relationships involving `_compile_graph()` (e.g. with `AttackChain` and `ContainmentAction`) actually correct?**
  _`_compile_graph()` has 15 INFERRED edges - model-reasoned connections that need verification._