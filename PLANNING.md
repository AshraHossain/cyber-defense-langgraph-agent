# PLANNING.md — cyber-defense-langgraph-agent

## What this is

A production-grade **AI Cyber-Defense Multi-Agent System** built with **FastAPI**, **LangGraph (`SqliteSaver` + `interrupt()` HITL)**, and **Google Gemini (`google-genai`)**. It parses heterogeneous security logs (SSH/auth, WAF/HTTP, CloudTrail/IAM, DNS/firewall), detects and correlates multi-stage threats in a **pure deterministic Python core**, recalls repeat-offender IOCs from persistent SQLite Incident Memory, simulates containment blast radius (**Simulate-Before-Commit**), verifies outputs with a **Blind Critic**, pauses high-risk actions for human approval, and logs every transition in a **SHA-256 hash-chained audit ledger**.

## Architecture

```mermaid
flowchart TB
    subgraph Edge["FastAPI Edge & Security (app/main.py, app/routers/)"]
        MW["Constant-Time Auth (401) • Approver Token Separation\nRate Limit (429) • OWASP Headers • 5MB / 500-Event Fail-Closed Cap (413)"]
        INC["POST /incidents/analyze • GET /incidents/{id} • POST /incidents/{id}/decision"]
        AUD["GET /audit • GET /audit/verify • GET /memory/iocs"]
    end

    subgraph Core["Pure Deterministic SecOps Core (app/core/)"]
        PAR["parsers.py\nSSH / WAF / CloudTrail / DNS\nSecret & PII Redaction"]
        DET["detector.py\nIOC Rules • MITRE ATT&CK\nDeterministic CVSS Scoring"]
        COR["correlator.py\nKill Chains • 3-Hop BFS Hunt"]
        SIM["simulator.py\nMandatory Actions • Blast Radius\nRollback Commands"]
        WDG["watchdog.py\n[EVT-###] Citations • Anti-Downgrade Gate"]
    end

    subgraph Graph["4-Agent LangGraph StateGraph (app/services/graph.py)"]
        TRI["triage_agent"]
        HNT["threat_hunter (max_hops=3)"]
        PLN["response_planner"]
        CRT["blind_critic (max_retries=2)"]
        HITL["hitl_gate (LangGraph interrupt())"]
        EXE["execute_and_audit"]
    end

    subgraph Storage["Isolated Adapters & Persistence (app/services/)"]
        GEM[("Google Gemini API\n(google-genai / GEMINI_MOCK=1)")]
        MEM[("SQLite Incident & IOC Memory")]
        CHK[("LangGraph SqliteSaver Checkpointer")]
        LED[("SHA-256 Hash-Chained Audit Ledger")]
    end

    MW --> INC & AUD
    INC --> PAR --> DET --> COR --> TRI
    TRI -- "LOW & no IOCs" --> EXE
    TRI -- "LOW+IOC / MEDIUM+" --> HNT --> PLN --> CRT --> HITL --> EXE
    DET -. read-only IOC counts .-> MEM
    PLN --> SIM
    CRT --> WDG
    TRI & HNT & PLN & CRT -. soft enrichment .-> GEM
    HITL <--> CHK
    EXE --> MEM & LED
```

## Module Map

| Layer | Path | Responsibility |
|---|---|---|
| Edge & Probes | `app/main.py` | FastAPI app, auth/approver middleware, rate limiter, OWASP headers, `/health`, `/readyz`. |
| Thin Routers | `app/routers/incidents.py`, `audit.py` | HTTP/MIME/size validation, delegate to `app/services/`, sanitized error mapping. |
| Frozen DTOs | `app/models/schemas.py` | Sole schema source (`ConfigDict(frozen=True)`). |
| Pure Core | `app/core/{parsers,detector,correlator,simulator,watchdog}.py` | Deterministic log parsing + PII/secret redaction, MITRE/IOC/CVSS detection, BFS hunting, Simulate-Before-Commit, Blind Critic watchdog. |
| Services | `app/services/{memory,audit,containment,gemini,graph}.py` | SQLite IOC memory, SHA-256 audit ledger, mock containment, retry-bounded Gemini adapter, LangGraph `StateGraph` + `SqliteSaver` + `interrupt()`. |
| Evaluation | `app/eval.py`, `data/scenarios/` | 20-case golden, benign, adversarial log-injection, and HITL/audit benchmark (`--live` supported). |
