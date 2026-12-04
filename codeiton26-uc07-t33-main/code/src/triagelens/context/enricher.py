"""Enrich findings with application inventory context."""

from __future__ import annotations

import json
from pathlib import Path
from triagelens.models import AppContext, Finding


class ContextEnricher:
    def __init__(self, inventory_path: Path) -> None:
        self._by_repo: dict[str, AppContext] = {}
        self._by_app_id: dict[str, AppContext] = {}
        if inventory_path.exists():
            raw = json.loads(inventory_path.read_text(encoding="utf-8"))
            for item in raw.get("applications", []):
                ctx = AppContext(**item, found=True)
                self._by_repo[ctx.repository_name] = ctx
                if ctx.application_id:
                    self._by_app_id[ctx.application_id] = ctx

    def enrich(self, finding: Finding) -> AppContext:
        if finding.application_id and finding.application_id in self._by_app_id:
            return self._by_app_id[finding.application_id]
        if finding.repository_name in self._by_repo:
            return self._by_repo[finding.repository_name]
        return AppContext(
            application_id=finding.application_id,
            repository_name=finding.repository_name,
            found=False,
        )

    def all_contexts(self) -> list[AppContext]:
        return list(self._by_repo.values())
