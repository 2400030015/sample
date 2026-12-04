"""Rules engine: runs universal + CWE detectors and populates missing-info gaps."""

from __future__ import annotations

from triagelens.config_loader import EngineConfig
from triagelens.detectors import DetectionOutcome, run_cwe_detector, run_universal_detectors
from triagelens.investigate.tracer import InvestigationContext
from triagelens.models import AppContext, MissingInformation


def evaluate_rules(
    ctx: InvestigationContext,
    app_ctx: AppContext,
    engine_cfg: EngineConfig,
) -> tuple[DetectionOutcome, MissingInformation]:
    outcome = DetectionOutcome()

    run_universal_detectors(ctx, outcome)
    run_cwe_detector(ctx, outcome)

    if not ctx.scanner_location_verified:
        outcome.evidence_gaps.append("EG-SCANNER-LOCATION")
        outcome.missing_code.append(ctx.scanner_location_note)

    if not app_ctx.found:
        outcome.evidence_gaps.append("EG-INVENTORY-MISSING")
        outcome.missing_runtime.append(
            f"Application '{ctx.finding.repository_name}' not found in inventory dataset."
        )

    fallback_files = [f.file for f in ctx.index.files.values() if f.fallback_used]
    if fallback_files:
        outcome.evidence_gaps.append("EG-PARSE-FAILURE")
        outcome.missing_code.append(f"Regex fallback parser used for: {', '.join(fallback_files)}")

    if ctx.finding.commit_hash or ctx.finding.branch_name:
        outcome.missing_runtime.append(
            "Commit hash and branch cannot be verified against a live VCS repository (synthetic snapshot)."
        )

    # Deduplicate lists deterministically
    outcome.contradictions = sorted(set(outcome.contradictions))
    outcome.evidence_gaps = sorted(set(outcome.evidence_gaps))
    outcome.assumptions = sorted(dict.fromkeys(outcome.assumptions))

    # Populate rule weights from YAML if present
    yaml_rules = {r["id"]: r for r in engine_cfg.fp_rules.get("rules", [])}
    for rr in outcome.rule_results:
        if rr.rule_id in yaml_rules and not rr.assumptions:
            rr.assumptions = list(yaml_rules[rr.rule_id].get("assumptions", []))

    missing = MissingInformation(
        code=sorted(set(outcome.missing_code)),
        configuration=sorted(set(outcome.missing_config)),
        dependency=sorted(set(outcome.missing_dependency)),
        runtime_context=sorted(dict.fromkeys(outcome.missing_runtime)),
    )
    return outcome, missing
