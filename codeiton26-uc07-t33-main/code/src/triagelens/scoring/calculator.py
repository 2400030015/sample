"""Deterministic scoring engine for FP confidence (0-100) and Reference score (0-100)."""

from __future__ import annotations

from triagelens.config_loader import EngineConfig
from triagelens.detectors.base import DetectionOutcome
from triagelens.investigate.tracer import InvestigationContext
from triagelens.models import (
    AppContext,
    EvidenceStance,
    HistoricalComparison,
    ScoreBlock,
    ScoreBreakdownItem,
)


def compute_scores(
    ctx: InvestigationContext,
    app_ctx: AppContext,
    outcome: DetectionOutcome,
    history: list[HistoricalComparison],
    engine_cfg: EngineConfig,
    rejected_llm_claims: int = 0,
) -> tuple[ScoreBlock, ScoreBlock]:
    fp_cfg = engine_cfg.fp_confidence
    ref_cfg = engine_cfg.reference_score

    # 1. FP Confidence (0-100)
    fp_factors = fp_cfg.get("factors", {})
    running = int(fp_cfg.get("base_score", 50))
    fp_rows: list[ScoreBreakdownItem] = [
        ScoreBreakdownItem(
            factor="Base neutral prior",
            evidence=[],
            contribution=running,
            running_total=running,
        )
    ]

    matched_rules = [rr for rr in outcome.rule_results if rr.matched]
    partial_rules = [rr for rr in outcome.rule_results if rr.partial and not rr.matched]

    if matched_rules and not outcome.contradictions:
        primary = matched_rules[0]
        pts = int(fp_factors.get("primary_fp_rule_satisfied", 35))
        running += pts
        fp_rows.append(
            ScoreBreakdownItem(
                factor=f"Primary FP rule {primary.rule_id} satisfied on all paths",
                evidence=list(primary.evidence),
                contribution=pts,
                running_total=running,
            )
        )
    elif partial_rules and not outcome.contradictions:
        pts = int(fp_factors.get("partial_fp_rule_satisfied", 10))
        running += pts
        fp_rows.append(
            ScoreBreakdownItem(
                factor=f"Partial FP rule match ({partial_rules[0].rule_id})",
                evidence=list(partial_rules[0].evidence),
                contribution=pts,
                running_total=running,
            )
        )

    if outcome.defense_in_depth_controls > 0 and not outcome.contradictions:
        per = int(fp_factors.get("additional_defense_in_depth_per_control", 5))
        cap = int(fp_factors.get("additional_defense_in_depth_max", 10))
        pts = min(cap, outcome.defense_in_depth_controls * per)
        running += pts
        fp_rows.append(
            ScoreBreakdownItem(
                factor=f"Additional defense-in-depth controls ({outcome.defense_in_depth_controls})",
                evidence=[],
                contribution=pts,
                running_total=running,
            )
        )

    if outcome.scanner_limitation_applies and not outcome.contradictions:
        pts = int(fp_factors.get("scanner_limitation_applies", 5))
        running += pts
        fp_rows.append(
            ScoreBreakdownItem(
                factor="Scanner known_limitation demonstrably applies",
                evidence=[],
                contribution=pts,
                running_total=running,
            )
        )

    supports_hist = [h for h in history if h.relation == "SUPPORTS" and h.historical_disposition == "LIKELY_FALSE_POSITIVE"]
    if supports_hist:
        per = int(fp_factors.get("historical_supports_per_case", 3))
        cap = int(fp_factors.get("historical_supports_max", 6))
        pts = min(cap, len(supports_hist) * per)
        running += pts
        fp_rows.append(
            ScoreBreakdownItem(
                factor=f"Historical precedent supports FP ({', '.join(h.case_id for h in supports_hist)})",
                evidence=[],
                contribution=pts,
                running_total=running,
            )
        )

    if outcome.contradictions:
        pen = int(fp_factors.get("contradiction_penalty", -40))
        contradict_evs = [ev.id for ev in outcome.evidence if ev.stance == EvidenceStance.CONTRADICTS_FP]
        for cd in outcome.contradictions:
            running += pen
            fp_rows.append(
                ScoreBreakdownItem(
                    factor=f"Contradiction detector fired: {cd}",
                    evidence=contradict_evs,
                    contribution=pen,
                    running_total=running,
                )
            )

    contrasts_hist = [h for h in history if h.relation == "CONTRASTS" or (h.relation == "SUPPORTS" and h.historical_disposition == "LIKELY_VALID_DEFECT")]
    if contrasts_hist:
        per = int(fp_factors.get("historical_contrasts_per_case", -3))
        cap = int(fp_factors.get("historical_contrasts_max", -6))
        pts = max(cap, len(contrasts_hist) * per)
        running += pts
        fp_rows.append(
            ScoreBreakdownItem(
                factor=f"Historical precedent signals valid defect / contrasts FP ({', '.join(h.case_id for h in contrasts_hist)})",
                evidence=[],
                contribution=pts,
                running_total=running,
            )
        )

    if ctx.finding.commit_hash or ctx.finding.branch_name:
        pen = int(fp_factors.get("unverifiable_commit_branch_penalty", -3))
        running += pen
        fp_rows.append(
            ScoreBreakdownItem(
                factor="Synthetic commit/branch unverifiable against live VCS",
                evidence=[],
                contribution=pen,
                running_total=running,
            )
        )

    if "EG-RUNTIME-TOGGLE" in outcome.evidence_gaps:
        pen = int(fp_factors.get("unknown_runtime_toggle_penalty", -15))
        running += pen
        fp_rows.append(
            ScoreBreakdownItem(
                factor="Unknown runtime toggle / deployment property affects security control",
                evidence=[ev.id for ev in outcome.evidence if ev.stance == EvidenceStance.NEEDS_EVIDENCE],
                contribution=pen,
                running_total=running,
            )
        )

    if not app_ctx.found:
        pen = int(fp_factors.get("missing_inventory_penalty", -5))
        running += pen
        fp_rows.append(
            ScoreBreakdownItem(
                factor="Application inventory context missing",
                evidence=[],
                contribution=pen,
                running_total=running,
            )
        )

    if not ctx.scanner_location_verified:
        pen = int(fp_factors.get("unverified_scanner_location_penalty", -10))
        running += pen
        fp_rows.append(
            ScoreBreakdownItem(
                factor="Scanner location unverified",
                evidence=[],
                contribution=pen,
                running_total=running,
            )
        )

    if outcome.contradictions:
        cap = int(fp_cfg.get("contradiction_cap", 30))
        if running > cap:
            diff = cap - running
            running = cap
            fp_rows.append(
                ScoreBreakdownItem(
                    factor=f"Contradiction cap applied (max {cap})",
                    evidence=[],
                    contribution=diff,
                    running_total=running,
                )
            )

    min_s = int(fp_cfg.get("min_score", 0))
    max_s = int(fp_cfg.get("max_score", 100))
    clamped_fp = max(min_s, min(max_s, running))
    if clamped_fp != running:
        fp_rows.append(
            ScoreBreakdownItem(
                factor=f"Clamped to [{min_s}, {max_s}]",
                evidence=[],
                contribution=clamped_fp - running,
                running_total=clamped_fp,
            )
        )

    fp_block = ScoreBlock(score=clamped_fp, breakdown=fp_rows)

    # 2. Reference Score (0-100)
    ref_factors = ref_cfg.get("factors", {})
    ref_pens = ref_cfg.get("penalties", {})
    ref_run = 0
    ref_rows: list[ScoreBreakdownItem] = []

    def add_ref(label: str, pts: int, evs: list[str] | None = None) -> None:
        nonlocal ref_run
        ref_run += pts
        ref_rows.append(
            ScoreBreakdownItem(
                factor=label,
                evidence=evs or [],
                contribution=pts,
                running_total=ref_run,
            )
        )

    if ctx.scanner_location_verified:
        add_ref("Scanner file + lines verified with matching sink", int(ref_factors.get("scanner_location_verified", 15)), ["E1"])

    if ctx.entry_methods and ctx.execution_paths:
        add_ref("Entry point identified", int(ref_factors.get("entry_point_identified", 15)))
        add_ref("Complete execution path(s) traced to sink", int(ref_factors.get("complete_execution_path_traced", 20)))
    elif ctx.flagged_class and any(a.name == "Configuration" for a in ctx.flagged_class.annotations):
        # @Configuration bean (e.g. DataSourceConfig) is a startup entry point
        add_ref("Configuration bean entry point identified", int(ref_factors.get("entry_point_identified", 15)))
        add_ref("Bean wiring path traced to sink", int(ref_factors.get("complete_execution_path_traced", 20)))

    deciding_evs = [
        ev.id for ev in outcome.evidence
        if ev.stance in (EvidenceStance.SUPPORTS_FP, EvidenceStance.CONTRADICTS_FP)
    ]
    if deciding_evs:
        add_ref("Deciding control (or absence) located with file + method + lines", int(ref_factors.get("deciding_control_or_absence_located", 20)), deciding_evs)

    if outcome.evidence and all(ev.verified for ev in outcome.evidence):
        add_ref("All cited symbols verified against parsed CodeIndex", int(ref_factors.get("all_citations_verified", 15)))

    # Wiring verified (DI / FilterRegistrationBean / SecurityFilterChain / config)
    if ctx.related_files or ctx.runtime_toggles or any(rr.matched or outcome.contradictions for rr in outcome.rule_results):
        add_ref("Relevant wiring / dependencies inspected", int(ref_factors.get("wiring_verified", 10)))

    # Historical comparison always performed (including "none relevant")
    add_ref("Historical comparison performed", int(ref_factors.get("historical_comparison_performed", 5)))

    unresolved_count = len(ctx.unresolved_interfaces) + (1 if "EG-EXTERNAL-LIB" in outcome.evidence_gaps else 0)
    if unresolved_count > 0:
        pen = int(ref_pens.get("unresolved_class_on_deciding_path", -15)) * unresolved_count
        add_ref(f"Unresolved class/interface on deciding path ({unresolved_count})", pen)

    fallback_count = sum(1 for f in ctx.index.files.values() if f.fallback_used)
    if fallback_count > 0:
        pen = int(ref_pens.get("parse_fallback_per_file", -5)) * fallback_count
        add_ref(f"Regex parse fallback used ({fallback_count} file(s))", pen)

    if rejected_llm_claims > 0:
        per = int(ref_pens.get("llm_claim_rejected_per_claim", -5))
        cap = int(ref_pens.get("llm_claim_rejected_max", -15))
        pen = max(cap, rejected_llm_claims * per)
        add_ref(f"Unverified LLM claims rejected ({rejected_llm_claims})", pen)

    ref_min = int(ref_cfg.get("min_score", 0))
    ref_max = int(ref_cfg.get("max_score", 100))
    clamped_ref = max(ref_min, min(ref_max, ref_run))
    if clamped_ref != ref_run:
        add_ref(f"Clamped to [{ref_min}, {ref_max}]", clamped_ref - ref_run)

    ref_block = ScoreBlock(score=clamped_ref, breakdown=ref_rows)
    return fp_block, ref_block
