from triagelens.classify import classify_finding
from triagelens.config_loader import load_engine_config
from triagelens.detectors.base import DetectionOutcome
from triagelens.models import Recommendation, ScoreBlock, ScoreBreakdownItem


def test_high_fp_low_reference_guard_forces_manual_review(code_root):
    cfg = load_engine_config(code_root / "config")
    fp = ScoreBlock(score=88, breakdown=[ScoreBreakdownItem(factor="test", contribution=88, running_total=88)])
    ref = ScoreBlock(score=50, breakdown=[ScoreBreakdownItem(factor="weak", contribution=50, running_total=50)])
    outcome = DetectionOutcome()
    rec, conf, reason, _ = classify_finding(fp, ref, outcome, cfg)
    assert rec == Recommendation.NEEDS_MORE_EVIDENCE
    assert "reference score" in reason.lower()


def test_contradiction_blocks_fp(code_root):
    cfg = load_engine_config(code_root / "config")
    fp = ScoreBlock(score=20, breakdown=[ScoreBreakdownItem(factor="cd", contribution=20, running_total=20)])
    ref = ScoreBlock(score=95, breakdown=[ScoreBreakdownItem(factor="ok", contribution=95, running_total=95)])
    outcome = DetectionOutcome(contradictions=["CD-PARTIAL-PARAM"])
    rec, conf, _, _ = classify_finding(fp, ref, outcome, cfg)
    assert rec == Recommendation.LIKELY_VALID_DEFECT
    assert conf >= 0.5
