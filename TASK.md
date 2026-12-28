# TASK.md — cyber-defense-langgraph-agent

Tracked milestones for Project #4. See [PLANNING.md](PLANNING.md).

## Backlog

- [ ] **Task 1:** Repo scaffold, governance harness (`PLANNING.md`, `AGENTS.md`, rules, skills), CI/Docker, frozen schemas.
- [ ] **Task 2:** Multi-format deterministic log parsers (`SSH`, `WAF`, `CloudTrail`, `DNS`) + secret/PII redaction + 500-event fail-closed cap.
- [ ] **Task 3:** Pure MITRE ATT&CK detector, 3-hop BFS correlator, Simulate-Before-Commit engine, and Blind Critic watchdog.
- [ ] **Task 4:** SQLite IOC Memory, SHA-256 hash-chained audit ledger, mock containment adapter, and retry-bounded Gemini service.
- [ ] **Task 5:** 4-agent LangGraph `StateGraph` with `SqliteSaver` checkpointing and `interrupt()` HITL approval gate.
- [ ] **Task 6:** FastAPI edge security middleware (constant-time auth + approver separation + rate limiting + OWASP headers) and thin routers.
- [ ] **Task 7:** 20-case golden, benign, adversarial log-injection, and HITL evaluation harness (offline + `--live` Gemini).
- [ ] **Task 8:** Dual-Mermaid `README.md`, `/graphify` knowledge graph, and whole-branch review gate.
