"""Classification logic applying configurable thresholds and safety guards."""

from __future__ import annotations

from triagelens.config_loader import EngineConfig
from triagelens.detectors.base import DetectionOutcome
from triagelens.models import Recommendation, ScoreBlock


def classify_finding(
    fp_block: ScoreBlock,
    ref_block: ScoreBlock,
    outcome: DetectionOutcome,
    engine_cfg: EngineConfig,
) -> tuple[Recommendation, float, str, str]:
    """Return (Recommendation, 0-1 confidence, classification_reason, recommended_next_action)."""
    th = engine_cfg.thresholds.get("thresholds", {})
    guards = engine_cfg.thresholds.get("guards", {})

    fp_min = int(th.get("fp_min_confidence", 75))
    ref_min = int(th.get("fp_min_reference", 65))
    valid_max = int(th.get("valid_max_confidence", 30))

    block_fp_on_contradiction = bool(guards.get("any_contradiction_blocks_fp", True))
    gap_forces_nme = bool(guards.get("deciding_gap_forces_needs_more_evidence", True))

    fp = fp_block.score
    ref = ref_block.score
    has_contradiction = bool(outcome.contradictions)

    if gap_forces_nme and outcome.deciding_gap and not has_contradiction:
        rec = Recommendation.NEEDS_MORE_EVIDENCE
        conf = round(0.4 + 0.4 * (ref / 100.0), 2)
        reason = "A deciding implementation, external library, or runtime configuration toggle is missing from the snapshot."
        next_act = "Request the missing implementation/runtime configuration from the application team before final triage."
    elif fp >= fp_min and ref >= ref_min and (not has_contradiction or not block_fp_on_contradiction):
        rec = Recommendation.LIKELY_FALSE_POSITIVE
        conf = round(min(fp, ref) / 100.0, 2)
        reason = f"FP confidence ({fp}) >= {fp_min} and reference score ({ref}) >= {ref_min} with no contradicting evidence."
        next_act = "Human reviewer to verify cited controls and accept false-positive disposition (no automated closure)."
    elif fp <= valid_max:
        rec = Recommendation.LIKELY_VALID_DEFECT
        conf = round(max(0.5, ((100 - fp) / 100.0) * (ref / 100.0)), 2)
        reason = f"FP confidence ({fp}) <= {valid_max} due to verified defect/contradiction indicators."
        next_act = "Human reviewer to confirm defect and prioritize remediation with the engineering team."
    elif fp >= fp_min and ref < ref_min:
        rec = Recommendation.NEEDS_MORE_EVIDENCE
        conf = round(0.4 + 0.4 * (ref / 100.0), 2)
        reason = f"High FP confidence ({fp}), but evidence completeness/reference score ({ref}) is below threshold ({ref_min})."
        next_act = "Manual review required: gather additional context to strengthen reference evidence."
    else:
        rec = Recommendation.NEEDS_MORE_EVIDENCE
        conf = round(0.4 + 0.4 * (ref / 100.0), 2)
        reason = f"FP confidence ({fp}) is inconclusive between valid ({valid_max}) and FP ({fp_min}) thresholds."
        next_act = "Manual review required to resolve inconclusive evidence."

    return rec, conf, reason, next_act
