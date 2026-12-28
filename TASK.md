# TASK.md — cyber-defense-langgraph-agent

Tracked milestones for Project #4. See [PLANNING.md](PLANNING.md).

## Completed

- [x] **Task 1:** Repo scaffold, governance harness (`PLANNING.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SECURITY.md`, `.claude/rules/` mirrored to `.agents/rules/`, `.claude/skills/` symlinked to `.agents/skills/`), CI/Docker, frozen schemas.
- [x] **Task 2:** Multi-format deterministic log parsers (`SSH`, `WAF`, `CloudTrail`, `DNS`) + automatic secret/PII redaction (`AKIA...`, Bearer, JWT, email, SSN) + fail-closed `500`-event cap.
- [x] **Task 3:** Pure MITRE ATT&CK detector, 3-hop BFS correlator, Simulate-Before-Commit blast-radius planner, and Blind Critic watchdog (with regression test for succeeded-login principal targeting caught by live Blind Critic).
- [x] **Task 4:** SQLite Incident & IOC Memory, tamper-evident SHA-256 hash-chained audit ledger, mock containment adapter, and retry-bounded Gemini service.
- [x] **Task 5:** 4-agent LangGraph `StateGraph` with `SqliteSaver` checkpointing, `interrupt()` HITL approvals (full/partial/reject), and fail-safe LLM degradation.
- [x] **Task 6:** FastAPI edge security middleware (`hmac.compare_digest` auth, separate `APPROVER_AUTH_TOKEN`, rate limiting, OWASP headers) and thin routers.
- [x] **Task 7:** 20-case golden, benign, adversarial log-injection, PII-redaction, and HITL evaluation harness (100% offline CI + 100% live Gemini verified).
- [x] **Task 8:** Dual-Mermaid `README.md`, `/graphify` knowledge graph, and fresh whole-branch code review gate.
