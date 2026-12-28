---
paths:
  - "app/services/**/*.py"
---
# Service Layer Rules (`app/services/`)

1. **Offline-First Determinism**: Respect `GEMINI_MOCK=1` (or placeholder keys) and support SQLite `:memory:` so default tests run 100% offline.
2. **Bounded Reliability & Fail-Safe Degradation**: Wrap external LLM calls in bounded retries (`max_retries=3`) and timeouts; degrade gracefully (`degraded_mode=True`) on LLM failure so high-severity alerts still reach `hitl_gate`.
3. **Untrusted Data Fencing**: Wrap all log text in `<untrusted_context>` boundaries after secret/PII redaction and tag neutralization.
4. **Mandatory HITL**: High-risk containment actions must pause via LangGraph `interrupt()` persisted in `SqliteSaver`.
