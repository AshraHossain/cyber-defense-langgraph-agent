---
name: hitl-incident-runbook
description: End-to-end procedure for running checkpointed LangGraph HITL incident analysis, approval/rejection resume, and SHA-256 audit verification.
---

# HITL Incident & Audit Verification Runbook

1. **Submit logs**: `POST /incidents/analyze` with JSON (`AnalyzeRequest`) or multipart file upload.
2. **Inspect paused checkpoint**: if `status == "pending_approval"`, review `proposed_actions` (blast radius, rollback command) and `citations` via `GET /incidents/{thread_id}`.
3. **Submit decision**: call `POST /incidents/{thread_id}/decision` with `APPROVER_AUTH_TOKEN` (if configured) and `{"decision": "approve" | "reject", "reviewer_id": "...", "rationale": "...", "approved_action_ids": [...]}`.
4. **Verify integrity**: call `GET /audit/verify` and assert `{"valid": true}` across all lifecycle entries (`incident_detected`, `hitl_paused`, `hitl_approved`/`hitl_rejected`, `containment_executed`, `incident_closed`).
5. **Confirm memory hygiene**: verify `GET /memory/iocs` records IOCs only for confirmed/approved incidents and never for rejected false positives.
