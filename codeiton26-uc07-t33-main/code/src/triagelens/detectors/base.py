"""Shared data structures for rule and CWE detectors."""

from __future__ import annotations

from dataclasses import dataclass, field
from triagelens.models import EvidenceItem, RuleResult


@dataclass
class DetectionOutcome:
    evidence: list[EvidenceItem] = field(default_factory=list)
    rule_results: list[RuleResult] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    evidence_gaps: list[str] = field(default_factory=list)
    deciding_gap: bool = False
    defense_in_depth_controls: int = 0
    scanner_limitation_applies: bool = False
    missing_code: list[str] = field(default_factory=list)
    missing_config: list[str] = field(default_factory=list)
    missing_dependency: list[str] = field(default_factory=list)
    missing_runtime: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    next_id_seq: int = 1

    def next_ev_id(self) -> str:
        eid = f"E{self.next_id_seq}"
        self.next_id_seq += 1
        return eid
