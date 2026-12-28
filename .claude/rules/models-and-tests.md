---
paths:
  - "app/models/**/*.py"
  - "tests/**/*.py"
---
# Schemas & Testing Rules

1. **Frozen DTOs**: Every Pydantic model in `app/models/schemas.py` must declare `model_config = ConfigDict(frozen=True)`.
2. **Offline-First TDD**: Mark tests `@pytest.mark.unit` or `@pytest.mark.integration` (100% offline); reserve `@pytest.mark.live` strictly for live Gemini checks. Maintain >=80% per-file and >=90% overall coverage.
