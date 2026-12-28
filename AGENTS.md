# AGENTS.md — cyber-defense-langgraph-agent

Portable agent instructions for Antigravity (Gemini), Claude Code, and Codex.

## What this project is

A FastAPI + LangGraph (`SqliteSaver` + `interrupt()` HITL) AI Cyber-Defense Multi-Agent service with a pure deterministic SecOps core (`app/core/`), SQLite Incident Memory, SHA-256 hash-chained audit ledger, secret/PII log redaction, and Google Gemini (`google-genai`, offline-first `GEMINI_MOCK=1`).

## Verified Commands

```bash
make setup            # uv sync
make check            # ruff lint (with Bandit S) + pytest (>=80% cov) + 20-case offline eval
make eval-live        # 20-case live Gemini evaluation -> data/eval_report_live.json
make dev              # uv run uvicorn app.main:app --reload
uv run pytest -m live # live Gemini roundtrip test
```

## Architecture & Invariants (Do Not Break)

1. **Single Frozen Schema Source**: All HTTP DTOs live in `app/models/schemas.py` with `ConfigDict(frozen=True)`.
2. **Thin Routers, Isolated SDKs**: Never import `langgraph`, `google.genai`, or `sqlite3` inside `app/routers/`.
3. **Deterministic SecOps Authority**: `app/core/` owns log parsing, secret/PII redaction, IOC/MITRE detection, severity scoring (`0.0–10.0`), BFS hunting, mandatory containment selection, and `[EVT-###]` verification. LLMs never lower deterministic severity or drop mandatory containment actions.
4. **Mandatory HITL & Fail-Safe Degradation**: High-risk containment (`block_ip`, `revoke_session`, `quarantine_iam_key`, `isolate_host`) must pause via LangGraph `interrupt()`. Gemini outages degrade to deterministic grounded output (`degraded_mode=True`) rather than dropping alerts.
5. **Offline-First Tests**: Default `uv run pytest` passes 100% offline (`GEMINI_MOCK=1`, SQLite `:memory:`).

## Governance & Skills

- Architecture & roadmap: [PLANNING.md](PLANNING.md), [SECURITY.md](SECURITY.md), [TASK.md](TASK.md).
- Scoped rules: `.claude/rules/` (mirrored to `.agents/rules/`): `core.md`, `routers.md`, `services.md`, `models-and-tests.md`.
- Repo skills: `.claude/skills/` (symlinked `SKILL.md` in `.agents/skills/`): `add-detection-rule`, `hitl-incident-runbook`.
