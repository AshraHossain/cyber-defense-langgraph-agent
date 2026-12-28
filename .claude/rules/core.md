---
paths:
  - "app/core/**/*.py"
---
# Pure Deterministic Core Rules (`app/core/`)

1. **100% Pure & Side-Effect-Free**: Never perform network calls, DB I/O, filesystem reads/writes, or `os.environ` reads inside `app/core/`.
2. **Never Mutate Inputs**: Return new frozen Pydantic models or new lists/dicts.
3. **SecOps Authority**: Log parsing, PII/secret redaction, IOC matching, MITRE mapping, severity scoring (`0.0–10.0`), BFS hunting, mandatory containment selection, and `[EVT-###]` verification live here—never in LLM prompts.
