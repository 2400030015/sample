"""Historical case comparison: checks deciding patterns without copying dispositions."""

from __future__ import annotations

from triagelens.detectors.base import DetectionOutcome
from triagelens.models import Finding, HistoricalCase, HistoricalComparison


def _evaluate_pattern(
    hcase: HistoricalCase,
    outcome: DetectionOutcome,
) -> tuple[str, bool, str]:
    """Return (relation: SUPPORTS|CONTRASTS|NOT_APPLICABLE, deciding_detail_present, explanation)."""
    matched_fp = any(rr.matched for rr in outcome.rule_results)
    has_contradiction = bool(outcome.contradictions)
    has_gap = outcome.deciding_gap
    hist_disp = hcase.historical_disposition

    # Check specific deciding patterns by CWE & historical outcome
    if has_gap:
        if hist_disp == "NEEDS_MORE_EVIDENCE":
            return (
                "SUPPORTS",
                True,
                f"Both cases depend on unavailable implementation/runtime configuration ({', '.join(outcome.evidence_gaps)}).",
            )
        return (
            "CONTRASTS",
            False,
            f"Historical case resolved as {hist_disp}, whereas the current case has an unresolved deciding gap ({', '.join(outcome.evidence_gaps)}).",
        )

    if matched_fp and not has_contradiction:
        if hist_disp == "LIKELY_FALSE_POSITIVE":
            # Check pattern compatibility for CWE-89 (allowlist vs generic parameterized)
            if hcase.cwe == "89":
                has_allowlist = any("allowlist" in ev.construct.lower() or "enum" in ev.construct.lower() for ev in outcome.evidence)
                if "allowlist" in hcase.relevant_pattern.lower() and not has_allowlist:
                    return (
                        "SUPPORTS",
                        True,
                        "Current query likewise prevents SQL injection through strict binding/enum controls rather than raw concatenation.",
                    )
            return (
                "SUPPORTS",
                True,
                f"The deciding control from {hcase.historical_case_id} ({hcase.relevant_pattern}) is verified in the current snapshot.",
            )
        return (
            "CONTRASTS",
            False,
            f"Historical case {hcase.historical_case_id} was {hist_disp} ({hcase.relevant_pattern}), whereas current code mitigates the sink.",
        )

    if has_contradiction:
        if hist_disp == "LIKELY_VALID_DEFECT":
            return (
                "SUPPORTS",
                True,
                f"Shares the same flaw pattern ({', '.join(outcome.contradictions)}) as {hcase.historical_case_id}: {hcase.relevant_pattern}",
            )
        if hist_disp == "LIKELY_FALSE_POSITIVE":
            return (
                "CONTRASTS",
                False,
                f"Looks similar at surface level, but lacks the deciding control of {hcase.historical_case_id} ({', '.join(outcome.contradictions)}).",
            )
        return (
            "CONTRASTS",
            False,
            f"Current case exhibits a concrete defect indicator ({', '.join(outcome.contradictions)}), unlike {hcase.historical_case_id}.",
        )

    return ("NOT_APPLICABLE", False, "No decisive pattern overlap with this historical case.")


def compare_historical_cases(
    finding: Finding,
    historical_cases: list[HistoricalCase],
    outcome: DetectionOutcome,
) -> list[HistoricalComparison]:
    same_cwe = [hc for hc in historical_cases if hc.cwe == finding.primary_cwe]
    # Also include 862 <-> 285 cross-reference as authorization family if exact CWE has none
    if not same_cwe and finding.primary_cwe == "285":
        same_cwe = [hc for hc in historical_cases if hc.cwe == "862"]

    comparisons: list[HistoricalComparison] = []
    for hc in sorted(same_cwe, key=lambda c: c.historical_case_id):
        relation, detail_present, explanation = _evaluate_pattern(hc, outcome)
        comparisons.append(
            HistoricalComparison(
                case_id=hc.historical_case_id,
                similarity=f"Same weakness CWE-{hc.cwe} ({hc.cwe_name}): {hc.finding_summary}",
                historical_disposition=hc.historical_disposition,
                relevant_pattern=hc.relevant_pattern,
                relation=relation,
                deciding_detail_present=detail_present,
                explanation=explanation,
            )
        )
    return comparisons
