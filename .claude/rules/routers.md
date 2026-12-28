---
paths:
  - "app/routers/**/*.py"
---
# Router Layer Rules (`app/routers/`)

1. **Thin HTTP Orchestration Only**: Validate MIME (`415`), size/event caps (`413`), and request bodies (`400`/`422`), then delegate to `app/services/`.
2. **Zero Direct SDK/Graph/DB Imports**: Never import `langgraph`, `google.genai`, or `sqlite3` inside `app/routers/`.
3. **Explicit Response Models & Error Safety**: Declare `response_model=...` on every route and never leak credentials, file paths, or stack traces in HTTP error responses.
