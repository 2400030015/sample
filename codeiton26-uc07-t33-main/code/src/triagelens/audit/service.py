"""Append-only audit trail service."""

from __future__ import annotations

from typing import Any, Optional
from triagelens.models import AuditEventRecord
from triagelens.storage import Database


class AuditService:
    def __init__(self, db: Database) -> None:
        self.db = db

    def record(
        self,
        actor: str,
        event_type: str,
        finding_id: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        config_hash: Optional[str] = None,
        result_hash: Optional[str] = None,
    ) -> AuditEventRecord:
        return self.db.append_audit_event(
            actor=actor,
            event_type=event_type,
            finding_id=finding_id,
            details=details,
            config_hash=config_hash,
            result_hash=result_hash,
        )

    def timeline(self, finding_id: Optional[str] = None) -> list[AuditEventRecord]:
        return self.db.list_audit_events(finding_id=finding_id)
