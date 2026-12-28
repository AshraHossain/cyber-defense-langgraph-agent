---
name: add-detection-rule
description: TDD procedure for adding a new deterministic MITRE ATT&CK detection rule, containment mapping, and SOC evaluation scenario in cyber-defense-langgraph-agent.
---

# Add a Deterministic Detection Rule

1. **Add failing unit test first** in `tests/test_core_detection.py` with both a positive attack fixture and a benign false-positive trap.
2. **Implement pure rule** in `app/core/detector.py`: emit a frozen `DetectionFinding` with exact `mitre_id`, `tactic`, `evidence_event_ids`, and deterministic base score (no LLM math).
3. **Map mandatory containment** in `app/core/simulator.py` with blast-radius calculation, `requires_hitl`, and rollback command.
4. **Add scenario & eval case** in `data/scenarios/` and `app/eval.py`.
5. **Verify gate**: run `make check` and confirm `ruff`, `pytest (>=80% cov)`, and `false_positive_rate == 0.0`.
