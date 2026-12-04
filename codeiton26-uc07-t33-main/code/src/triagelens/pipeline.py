"""End-to-end deterministic investigation pipeline."""

from __future__ import annotations

from typing import Optional

from triagelens import __version__
from triagelens.classify import classify_finding
from triagelens.config_loader import EngineConfig, hash_result
from triagelens.history import compare_historical_cases
from triagelens.index import build_code_index
from triagelens.investigate import investigate_structure
from triagelens.llm import generate_narrative
from triagelens.llm.narrator import build_deterministic_explanation
from triagelens.models import (
    AppContext,
    Finding,
    HistoricalCase,
    InspectedArtifact,
    InvestigationResult,
    ScannerRule,
)
from triagelens.rules import evaluate_rules
from triagelens.scoring import compute_scores
from triagelens.settings import Settings
from triagelens.snapshot import SnapshotLoader
from triagelens.verify import verify_evidence_items


def run_investigation(
    finding: Finding,
    app_ctx: AppContext,
    rule: Optional[ScannerRule],
    historical_cases: list[HistoricalCase],
    snapshot_loader: SnapshotLoader,
    engine_cfg: EngineConfig,
    settings: Settings,
) -> tuple[InvestigationResult, list[dict]]:
    """Run all investigation stages and return (InvestigationResult, rejected_llm_claims)."""
    snapshot_dir = snapshot_loader.resolve_folder(finding.source_code_folder)
    java_files = snapshot_loader.list_java_files(snapshot_dir)
    index = build_code_index(snapshot_dir, java_files)

    ctx = investigate_structure(finding, rule, index, snapshot_dir=snapshot_dir)
    outcome, missing_info = evaluate_rules(ctx, app_ctx, engine_cfg)

    # Verify all citations before scoring and narrative generation
    verify_evidence_items(outcome.evidence, index)

    history = compare_historical_cases(finding, historical_cases, outcome)

    # First-pass scores (without LLM rejections)
    fp_block, ref_block = compute_scores(ctx, app_ctx, outcome, history, engine_cfg, rejected_llm_claims=0)
    recommendation, confidence, reason, next_action = classify_finding(fp_block, ref_block, outcome, engine_cfg)

    # Optional LLM narrative gated by citation verifier
    narr_out = generate_narrative(finding, recommendation, outcome.evidence, ctx.execution_paths, index, settings)
    if narr_out.rejected_claims:
        fp_block, ref_block = compute_scores(
            ctx, app_ctx, outcome, history, engine_cfg, rejected_llm_claims=len(narr_out.rejected_claims)
        )
        recommendation, confidence, reason, next_action = classify_finding(fp_block, ref_block, outcome, engine_cfg)

    explanation = build_deterministic_explanation(
        finding=finding,
        recommendation=recommendation,
        reason=reason,
        outcome=outcome,
        history=history,
        paths=ctx.execution_paths,
    )

    flagged_rel = ctx.flagged_file.file if ctx.flagged_file else finding.file_name
    related_set = {rf.file for rf in ctx.related_files}
    inspected: list[InspectedArtifact] = []
    for fname in sorted(index.files.keys()):
        fi = index.files[fname]
        role = "flagged" if fname == flagged_rel else ("related" if fname in related_set else "distractor")
        inspected.append(
            InspectedArtifact(
                file=fname,
                parsed=fi.parsed,
                fallback_used=fi.fallback_used,
                role=role,
            )
        )

    result = InvestigationResult(
        finding_id=finding.finding_id,
        recommendation=recommendation,
        confidence=confidence,
        fp_confidence=fp_block,
        reference_score=ref_block,
        technical_explanation=explanation,
        llm_narrative=narr_out.narrative,
        related_files=ctx.related_files,
        distractor_files=ctx.distractor_files,
        execution_paths=ctx.execution_paths,
        evidence=outcome.evidence,
        rule_results=outcome.rule_results,
        contradictions=outcome.contradictions,
        evidence_gaps=outcome.evidence_gaps,
        historical_context=history,
        missing_information=missing_info,
        assumptions=outcome.assumptions,
        inspected_artifacts=inspected,
        scanner_location_verified=ctx.scanner_location_verified,
        recommended_next_action=next_action,
        config_hash=engine_cfg.config_hash,
        engine_version=__version__,
    )
    result.result_hash = hash_result(result.model_dump(mode="json"))
    return result, narr_out.rejected_claims
