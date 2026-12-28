"""Isolated dry-run / mock ContainmentAdapter for approved SecOps actions."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.models.schemas import ContainmentAction


def execute_containment_actions(
    actions: list[ContainmentAction],
) -> list[dict[str, Any]]:
    """Execute approved containment actions via the safe deterministic mock adapter."""
    now = datetime.now(UTC).isoformat()
    receipts: list[dict[str, Any]] = []
    for action in actions:
        receipts.append(
            {
                "action_id": action.action_id,
                "action_type": action.action_type,
                "target": action.target,
                "status": "executed_mock",
                "executed_at": now,
                "rollback_command": action.rollback_command,
            }
        )
    return receipts
