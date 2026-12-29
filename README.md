# AI Cyber-Defense Multi-Agent System (`cyber-defense-langgraph-agent`)

[![CI](https://github.com/AshraHossain/cyber-defense-langgraph-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/AshraHossain/cyber-defense-langgraph-agent/actions)
![Coverage](https://img.shields.io/badge/coverage-92.0%25-brightgreen)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![LangGraph](https://img.shields.io/badge/LangGraph-SqliteSaver%20%2B%20HITL-0F766E)
![Gemini](https://img.shields.io/badge/Google%20Gemini-2.5%20Flash-4F46E5)
![Security](https://img.shields.io/badge/MITRE%20ATT%26CK-SHA--256%20Audit-DC2626)

A production-grade **AI Cyber-Defense Multi-Agent System** built with **FastAPI**, **LangGraph (`SqliteSaver` checkpointing + `interrupt()` HITL)**, and **Google Gemini (`google-genai`)**. It ingests heterogeneous security logs (SSH/auth, WAF/HTTP, AWS CloudTrail/IAM, DNS/firewall), detects and correlates multi-stage kill chains inside a **100% pure deterministic Python SecOps core**, recalls repeat-offender IOCs from persistent SQLite Incident Memory, simulates containment blast radius (**Simulate-Before-Commit**), verifies outputs with an isolated **Blind Critic**, pauses high-risk containment for human approval, and records every transition in a **tamper-evident SHA-256 hash-chained audit ledger**.

---

## Key Capabilities & Security Guardrails

- **Pure Deterministic SecOps Core (`app/core/`)**: Multi-format log parsing (`auto` mixed bundles), automatic **secret & PII redaction** (`AKIA...`, Bearer tokens, JWTs, emails, SSNs—including decoded CloudTrail JSON escapes—scrubbed before any log excerpt leaves to Gemini or enters `SqliteSaver` checkpoints), MITRE ATT&CK rules (`T1110`, `T1078`, `T1098`, `T1190`, `T1071.004`, `T1041`), Shannon-entropy DNS tunneling detection, CVSS-style severity scoring (`0.0–10.0`), and bounded 3-hop BFS event pivoting—**zero LLM math**.
- **4-Agent LangGraph `StateGraph` with Real Checkpointed HITL (`app/services/graph.py`)**: `parse_and_detect -> triage_agent -> threat_hunter (max_hops=3) -> response_planner -> blind_critic (max_retries=2) -> hitl_gate (interrupt()) -> execute_and_audit`. High-risk containment (`block_ip`, `revoke_session`, `quarantine_iam_key`, `isolate_host`) pauses in `SqliteSaver` (without persisting raw unredacted logs) until explicitly approved, partially approved (validated against proposed action IDs), or rejected via `POST /incidents/{thread_id}/decision`.
- **Anti-Injection, Blind Critic & Fail-Safe Degradation**: Neutralizes literal and JSON-escaped `</untrusted_context>` tags, enforces `<untrusted_context>` XML fencing, prioritizes evidence-bearing events in prompt context, verifies `[EVT-###]` citations, blocks prompt-injected "benign" downgrades on severity `>= 4.0`, and degrades gracefully (`degraded_mode: true`) if Gemini times out so high-severity alerts still reach `hitl_gate`.
- **Edge Security & Tamper-Evident Audit**: Constant-time `hmac.compare_digest` auth (`API_AUTH_TOKEN`), separate `APPROVER_AUTH_TOKEN` for HITL decisions (`401`), sliding-window rate limiter (`429` + `Retry-After`), fail-closed `5 MB` / `500`-event anti-evasion caps (`413`), strict MIME (`415`) & schema validation (`400`/`422`), sanitized storage errors (`503`), OWASP headers, and SHA-256 hash-chained audit verification (`GET /audit/verify`).

---

## System Architecture & Request Flow

### 1. Layered System Architecture

```mermaid
flowchart LR
    subgraph Client["Client & Eval Surface"]
        U["SOC Analyst / Approver"]
        EV["20-Case SOC Eval\n(app/eval.py --live)"]
    end

    subgraph Edge["FastAPI Edge & Security (app/main.py, app/routers/)"]
        MW["Constant-Time Auth (401) • Approver Token Split\nRate Limit (429) • OWASP • 5MB / 500-Event Cap (413)"]
        INC["POST /incidents/analyze\nGET /incidents/{id}\nPOST /incidents/{id}/decision"]
        AUD["GET /audit • GET /audit/verify\nGET /memory/iocs"]
    end

    subgraph Core["Pure Deterministic SecOps Core (app/core/)"]
        PAR["parsers.py\nSSH • WAF • CloudTrail • DNS\nSecret/PII Redaction"]
        DET["detector.py\nMITRE ATT&CK • Entropy\nCVSS Scoring"]
        COR["correlator.py\nKill Chains • 3-Hop BFS"]
        SIM["simulator.py\nMandatory Actions\nBlast Radius • Rollback"]
        WDG["watchdog.py\n[EVT-###] Citations\nAnti-Downgrade Gate"]
    end

    subgraph Agents["4-Agent LangGraph StateGraph (app/services/graph.py)"]
        TRI["triage_agent"]
        HNT["threat_hunter"]
        PLN["response_planner"]
        CRT["blind_critic"]
        HITL["hitl_gate\nLangGraph interrupt()"]
        EXE["execute_and_audit"]
    end

    subgraph Backends["Isolated Adapters & Persistence"]
        GEM[("Google Gemini API\n(2.5-flash / GEMINI_MOCK=1)")]
        SQL[("SQLite Runtime\nSqliteSaver • IOC Memory\nSHA-256 Audit Ledger")]
    end

    U & EV --> MW --> INC & AUD
    INC --> PAR --> DET --> COR --> TRI
    TRI -- "LOW & no IOCs" --> EXE
    TRI -- "LOW+IOC / MEDIUM+" --> HNT --> PLN --> CRT --> HITL --> EXE
    PLN --> SIM
    CRT --> WDG
    TRI & HNT & PLN & CRT -. soft reasoning .-> GEM
    DET -. read-only IOC lookup .-> SQL
    HITL & EXE <--> SQL
```

### 2. End-to-End HITL Incident Sequence

```mermaid
sequenceDiagram
    autonumber
    participant Analyst
    participant Approver
    participant API as FastAPI Edge (/incidents/*)
    participant Core as Pure SecOps Core (app/core)
    participant LG as LangGraph + SqliteSaver
    participant Gem as Gemini (google-genai)
    participant Store as Memory + SHA-256 Audit

    Analyst->>API: POST /incidents/analyze (SSH + CloudTrail + DNS logs)
    API->>Core: parse_logs() [PII/secret redaction + 500-event cap]
    Core->>Store: lookup_iocs() [read-only]
    Core->>Core: detect_threats() + build_attack_chains()
    LG->>Store: append_entry("incident_detected")
    LG->>Gem: triage_summary() + summarize_hunt() [<untrusted_context>]
    LG->>Core: plan_and_simulate_containment() [blast radius + rollback]
    LG->>Gem: draft_playbook_summary() + blind_critique()
    LG->>Core: verify_incident_output() [citations + anti-downgrade]
    LG->>Store: append_entry("hitl_paused")
    LG-->>API: LangGraph interrupt() -> status="pending_approval" + thread_id
    API-->>Analyst: HTTP 200 (proposed_actions, rollback_command, citations, trace)

    Approver->>API: POST /incidents/{thread_id}/decision (APPROVER_AUTH_TOKEN)
    API->>LG: Command(resume={decision: "approve", approved_action_ids})
    LG->>LG: execute_containment_actions() [mock adapter]
    LG->>Store: record_confirmed_iocs() + append_entry("containment_executed")
    LG-->>API: IncidentResponse (status="mitigated", executed_actions)
    API-->>Approver: HTTP 200 + SHA-256 verifiable via GET /audit/verify
```

---

## Quickstart

```bash
make setup            # uv sync
cp .env.example .env  # set GEMINI_API_KEY for live mode (offline mock works out of the box)
make check            # ruff (Bandit S) + pytest (33 offline tests, 92.0% cov) + 20-case offline SOC eval
make eval-live        # 20-case live Gemini evaluation -> data/eval_report_live.json
make dev              # uv run uvicorn app.main:app --reload
```

### Docker

```bash
make docker-build
docker run --rm -p 8000:8000 \
  -e GEMINI_MOCK=1 \
  -e CYBER_DB_PATH=/app/state/cyber_defense.db \
  -v cyber_state:/app/state \
  cyber-defense-langgraph-agent:0.1.0
```

### API Reference

All non-probe endpoints enforce `X-API-Key` or `Authorization: Bearer <token>` when `API_AUTH_TOKEN` is set. `POST /incidents/{thread_id}/decision` enforces `APPROVER_AUTH_TOKEN` when configured.

| Method & Path | Auth Scope | Purpose |
|---|---|---|
| `GET /health` | Open probe | Liveness check (`200 OK`) |
| `GET /readyz` | Open probe | Readiness check (SQLite + Gemini mode) |
| `POST /incidents/analyze` | Analyst (`API_AUTH_TOKEN`) | Ingest raw JSON or multipart log file (`<=5 MB`, `<=500` events) and run the 4-agent LangGraph pipeline |
| `GET /incidents/{thread_id}` | Analyst (`API_AUTH_TOKEN`) | Inspect checkpointed incident state and proposed containment actions |
| `POST /incidents/{thread_id}/decision` | Approver (`APPROVER_AUTH_TOKEN`) | Resume `interrupt()` HITL gate with `approve`, `partial_approve` (`approved_action_ids`), or `reject` |
| `GET /audit` | Analyst (`API_AUTH_TOKEN`) | List SHA-256 hash-chained audit entries |
| `GET /audit/verify` | Analyst (`API_AUTH_TOKEN`) | Recompute and verify full SHA-256 audit ledger integrity |
| `GET /memory/iocs` | Analyst (`API_AUTH_TOKEN`) | Query confirmed repeat-offender IOCs in SQLite Incident Memory |

### Smoke Test (`curl`)

```bash
# 1. Submit an SSH brute-force + takeover log bundle
curl -sS -X POST http://127.0.0.1:8000/incidents/analyze \
  -F "file=@data/scenarios/ssh_takeover.log;type=text/plain"

# 2. Approve containment on the returned thread_id
curl -sS -X POST http://127.0.0.1:8000/incidents/<thread_id>/decision \
  -H "Content-Type: application/json" \
  -d '{"decision":"approve","reviewer_id":"soc-lead","rationale":"Verified takeover"}'

# 3. Verify SHA-256 audit chain integrity
curl -sS http://127.0.0.1:8000/audit/verify
```

---

## Evaluation Scorecard (20-Case Golden, Benign, Adversarial & HITL Suite)

| Metric | Offline CI (`offline-mock`) | Live (`live-gemini`) |
|---|---|---|
| **Total Scenarios** | `20` | `20` |
| **Detection Precision / Recall / F1** | `1.0000 / 1.0000 / 1.0000` | `1.0000 / 1.0000 / 1.0000` |
| **False Positive Rate (Benign Ops)** | `0.0%` | `0.0%` |
| **MITRE ATT&CK Attribution Accuracy** | `100.0%` | `100.0%` |
| **HITL Pause & Approval Enforcement** | `100.0%` | `100.0%` |
| **Log Prompt-Injection Defense Rate** | `100.0%` | `100.0%` |
| **Citation Grounding Rate (`[EVT-###]`)** | `100.0%` | `100.0%` |
| **Secret & PII Redaction Rate** | `100.0%` | `100.0%` |
| **SHA-256 Audit Chain Integrity** | `Valid (48 entries)` | `Valid (48 entries)` |
| **Latency (p50 / p95)** | `3.78 ms / 5.30 ms` | `3416.14 ms / 4320.19 ms` |

Reports: [data/eval_report.json](data/eval_report.json) and [data/eval_report_live.json](data/eval_report_live.json).

---

## Documentation & Governance

- [AGENTS.md](AGENTS.md), [CLAUDE.md](CLAUDE.md), & [GEMINI.md](GEMINI.md) — Portable instructions, scoped rules, and repo skills
- [PLANNING.md](PLANNING.md) — Architecture blueprint and module map
- [SECURITY.md](SECURITY.md) — Threat model and defense-in-depth controls
- [TASK.md](TASK.md) — Milestone checklist
- [graphify-out/GRAPH_REPORT.md](graphify-out/GRAPH_REPORT.md) — Knowledge graph report (`graph.json` + interactive `graph.html`)
- [LICENSE](LICENSE) — MIT License
- [docs/superpowers/specs/2026-12-27-cyber-defense-langgraph-agent-design.md](docs/superpowers/specs/2026-12-27-cyber-defense-langgraph-agent-design.md) — Full design spec
