"""Core Pydantic data models for TriageLens."""

from __future__ import annotations

import warnings
from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field

warnings.filterwarnings(
    "ignore",
    message='Field name "construct" in "EvidenceItem" shadows an attribute in parent "BaseModel"',
)


class InvestigationStatus(str, Enum):
    NOT_STARTED = "NOT_STARTED"
    IN_PROGRESS = "IN_PROGRESS"
    ANALYZED = "ANALYZED"
    HUMAN_REVIEW_PENDING = "HUMAN_REVIEW_PENDING"
    REVIEWED = "REVIEWED"


class Recommendation(str, Enum):
    LIKELY_FALSE_POSITIVE = "LIKELY_FALSE_POSITIVE"
    NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"
    LIKELY_VALID_DEFECT = "LIKELY_VALID_DEFECT"


class ReviewAction(str, Enum):
    ACCEPT = "ACCEPT"
    OVERRIDE = "OVERRIDE"
    ESCALATE = "ESCALATE"


class EvidenceRole(str, Enum):
    SCANNER_FLAGGED = "SCANNER_FLAGGED"
    ENTRY_POINT = "ENTRY_POINT"
    DATA_FLOW = "DATA_FLOW"
    CONTROL_PRESENT = "CONTROL_PRESENT"
    CONTROL_MISSING = "CONTROL_MISSING"
    CONTROL_INSUFFICIENT = "CONTROL_INSUFFICIENT"
    EXTERNAL_DEPENDENCY = "EXTERNAL_DEPENDENCY"


class EvidenceStance(str, Enum):
    SUPPORTS_FP = "SUPPORTS_FP"
    CONTRADICTS_FP = "CONTRADICTS_FP"
    NEEDS_EVIDENCE = "NEEDS_EVIDENCE"
    NEUTRAL = "NEUTRAL"


class Finding(BaseModel):
    finding_id: str
    application_id: Optional[str] = None
    component_id: Optional[str] = None
    repository_name: str
    branch_name: Optional[str] = None
    commit_hash: Optional[str] = None
    repo_url: Optional[str] = None
    scan_type: Optional[str] = "SAST"
    primary_cwe: str
    cwe_name: str
    category_name: str
    title: Optional[str] = None
    scanner_severity: str = "MEDIUM"
    scanner_confidence: str = "medium"
    scanner_rule_id: str
    scanner_message: str
    file_name: str
    start_line: int
    end_line: int
    affected_version: Optional[str] = None
    remediation: Optional[str] = None
    source_code_folder: str
    status: InvestigationStatus = InvestigationStatus.NOT_STARTED
    ai_recommendation: Optional[Recommendation] = None
    final_disposition: Optional[str] = None
    updated_at: Optional[str] = None


class AppContext(BaseModel):
    application_id: Optional[str] = None
    repository_name: str
    application_name: Optional[str] = None
    app_type: Optional[str] = None
    internet_exposure: Optional[str] = None
    hosting_zone: Optional[str] = None
    tech_stack: Optional[str] = None
    auth_pattern: Optional[str] = None
    data_classification: Optional[str] = None
    upstream_dependencies: list[str] = Field(default_factory=list)
    downstream_dependencies: list[str] = Field(default_factory=list)
    found: bool = True


class ScannerRule(BaseModel):
    rule_id: str
    rule_name: str
    cwe: str
    cwe_name: str
    category: str
    cwe_description: str
    severity: str
    what_the_rule_detects: str
    untrusted_sources: list[str] = Field(default_factory=list)
    sinks: list[str] = Field(default_factory=list)
    confidence_levels: dict[str, str] = Field(default_factory=dict)
    known_limitations: list[str] = Field(default_factory=list)


class HistoricalEvidenceItem(BaseModel):
    file: str
    code: str
    explanation: str


class HistoricalCase(BaseModel):
    historical_case_id: str
    cwe: str
    cwe_name: str
    finding_summary: str
    evidence: list[HistoricalEvidenceItem] = Field(default_factory=list)
    investigation_summary: str
    relevant_pattern: str
    historical_disposition: str


class RelatedFile(BaseModel):
    file: str
    reason: str


class EvidenceItem(BaseModel):
    id: str
    file: str
    method: Optional[str] = None
    lines: list[int] = Field(default_factory=list)
    role: EvidenceRole
    construct: str
    relationship: str
    why_it_matters: str
    stance: EvidenceStance = EvidenceStance.NEUTRAL
    verified: bool = False


class RuleResult(BaseModel):
    rule_id: str
    family: str
    matched: bool
    partial: bool = False
    evidence: list[str] = Field(default_factory=list)
    locations: list[str] = Field(default_factory=list)
    assumptions: list[str] = Field(default_factory=list)
    contradicting: list[str] = Field(default_factory=list)
    gaps: list[str] = Field(default_factory=list)
    summary: str = ""


class HistoricalComparison(BaseModel):
    case_id: str
    similarity: str
    historical_disposition: str
    relevant_pattern: str
    relation: str  # SUPPORTS | CONTRASTS | NOT_APPLICABLE
    deciding_detail_present: bool
    explanation: str = ""


class MissingInformation(BaseModel):
    code: list[str] = Field(default_factory=list)
    configuration: list[str] = Field(default_factory=list)
    dependency: list[str] = Field(default_factory=list)
    runtime_context: list[str] = Field(default_factory=list)


class ScoreBreakdownItem(BaseModel):
    factor: str
    evidence: list[str] = Field(default_factory=list)
    contribution: int
    running_total: int


class ScoreBlock(BaseModel):
    score: int
    breakdown: list[ScoreBreakdownItem] = Field(default_factory=list)


class InspectedArtifact(BaseModel):
    file: str
    parsed: bool
    fallback_used: bool = False
    role: str  # flagged | related | distractor


class InvestigationResult(BaseModel):
    finding_id: str
    recommendation: Recommendation
    confidence: float
    fp_confidence: ScoreBlock
    reference_score: ScoreBlock
    technical_explanation: str
    llm_narrative: Optional[str] = None
    related_files: list[RelatedFile] = Field(default_factory=list)
    distractor_files: list[str] = Field(default_factory=list)
    execution_paths: list[list[str]] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    rule_results: list[RuleResult] = Field(default_factory=list)
    contradictions: list[str] = Field(default_factory=list)
    evidence_gaps: list[str] = Field(default_factory=list)
    historical_context: list[HistoricalComparison] = Field(default_factory=list)
    missing_information: MissingInformation = Field(default_factory=MissingInformation)
    assumptions: list[str] = Field(default_factory=list)
    inspected_artifacts: list[InspectedArtifact] = Field(default_factory=list)
    scanner_location_verified: bool = True
    recommended_next_action: str = ""
    config_hash: str = ""
    engine_version: str = "0.1.0"
    result_hash: str = ""


class ReviewDecisionRequest(BaseModel):
    reviewer: str
    action: ReviewAction
    final_disposition: Optional[str] = None
    comment: str = ""
    edited_explanation: Optional[str] = None


class ReviewDecisionRecord(BaseModel):
    id: int
    finding_id: str
    run_id: Optional[int] = None
    reviewer: str
    action: ReviewAction
    final_disposition: str
    edited_explanation: Optional[str] = None
    comment: str
    decided_at: str


class AuditEventRecord(BaseModel):
    id: int
    ts: str
    actor: str
    finding_id: Optional[str] = None
    event_type: str
    details_json: dict[str, Any] = Field(default_factory=dict)
    config_hash: Optional[str] = None
    result_hash: Optional[str] = None


class IngestReport(BaseModel):
    loaded: int
    rejected: int
    deduplicated: int
    errors: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
