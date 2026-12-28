# CLAUDE.md — cyber-defense-langgraph-agent

Read [AGENTS.md](AGENTS.md) and [PLANNING.md](PLANNING.md) for architecture, invariants, and verified commands.

## Quick Commands

```bash
make setup            # uv sync
make check            # ruff (Bandit S) + offline pytest (>=80% cov) + 20-case SOC eval
make eval-live        # live Gemini 20-case benchmark
make dev              # uv run uvicorn app.main:app --reload
```

## Key Boundaries

- `app/core/` is 100% pure Python (no network, DB, or env reads).
- `app/routers/` never imports `langgraph`, `google.genai`, or `sqlite3`.
- High-risk containment actions must pause via LangGraph `interrupt()` and require `APPROVER_AUTH_TOKEN` (when configured) on `POST /incidents/{thread_id}/decision`.
- Scoped rules live in `.claude/rules/` (mirrored to `.agents/rules/`); repo skills live in `.claude/skills/*/SKILL.md` (symlinked inside `.agents/skills/*/`).
