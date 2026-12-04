"""UI view-model builders deriving plain-English summaries, path nodes, and actionable gaps from engine results."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from triagelens.config_loader import EngineConfig
from triagelens.index import CodeIndex, build_code_index
from triagelens.investigate.tracer import _detect_runtime_toggles
from triagelens.models import (
    AppContext,
    AuditEventRecord,
    EvidenceItem,
    EvidenceRole,
    EvidenceStance,
    Finding,
    HistoricalComparison,
    InvestigationResult,
    Recommendation,
    ReviewDecisionRecord,
    ScannerRule,
)
from triagelens.snapshot import SnapshotLoader

REC_SUBTITLE = {
    Recommendation.LIKELY_FALSE_POSITIVE: "Likely FP",
    Recommendation.NEEDS_MORE_EVIDENCE: "Needs manual review",
    Recommendation.LIKELY_VALID_DEFECT: "Likely valid",
}

_STANCE_ORDER = {
    EvidenceStance.CONTRADICTS_FP: 0,
    EvidenceStance.SUPPORTS_FP: 1,
    EvidenceStance.NEEDS_EVIDENCE: 2,
    EvidenceStance.NEUTRAL: 3,
}

_STANCE_GROUP = {
    EvidenceStance.CONTRADICTS_FP: "contradicts",
    EvidenceStance.SUPPORTS_FP: "supports",
    EvidenceStance.NEEDS_EVIDENCE: "needs",
    EvidenceStance.NEUTRAL: "neutral",
}

_CODE_TAG_RE = re.compile(r"\b(?:CD|EG|FPR)-[A-Z0-9-]+\b")


def build_code_legend(engine_cfg: EngineConfig) -> dict[str, str]:
    """Return mapping of internal rule/contradiction/gap codes to plain-English explanations."""
    legend: dict[str, str] = {}
    for r in engine_cfg.fp_rules.get("rules", []):
        if r.get("id") and r.get("description"):
            legend[str(r["id"])] = str(r["description"])
    for item in engine_cfg.fp_rules.get("contradiction_detectors", []):
        if item.get("id") and item.get("description"):
            legend[str(item["id"])] = str(item["description"])
    for item in engine_cfg.fp_rules.get("evidence_gap_detectors", []):
        if item.get("id") and item.get("description"):
            legend[str(item["id"])] = str(item["description"])
    return legend


def _relative_time(iso_ts: str, now: Optional[datetime] = None) -> str:
    if not iso_ts:
        return ""
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
    except ValueError:
        return iso_ts
    cur = now or datetime.now(timezone.utc)
    secs = max(0, int((cur - dt).total_seconds()))
    if secs < 45:
        return "just now"
    mins = secs // 60
    if mins < 60:
        return f"{mins} min ago"
    hours = mins // 60
    if hours < 24:
        return f"{hours} hr ago"
    days = hours // 24
    return f"{days} d ago"


def _load_snapshot_index(finding: Finding, snapshot_loader: Optional[SnapshotLoader]) -> Optional[CodeIndex]:
    if snapshot_loader is None:
        return None
    try:
        snap_dir = snapshot_loader.resolve_folder(finding.source_code_folder)
        java_files = snapshot_loader.list_java_files(snap_dir)
        return build_code_index(snap_dir, java_files)
    except Exception:
        return None


def _short_class_method(fqn_or_text: str) -> str:
    return fqn_or_text.strip()


def _extract_conditional_branches(index: Optional[CodeIndex]) -> list[dict[str, Any]]:
    """Inspect @ConditionalOnProperty / @Profile classes to build generic conditional fork branches."""
    if index is None:
        return []
    toggles = _detect_runtime_toggles(index)
    branches: list[dict[str, Any]] = []
    for t in toggles:
        kind = t.get("kind", "")
        if kind not in ("ConditionalOnProperty", "Profile"):
            continue
        cls_name = t.get("class", "")
        cls = index.classes_by_name.get(cls_name)
        fi = index.get_file(t.get("file", ""))
        args = t.get("args", "")
        prop_name = ""
        prop_val = ""
        m_name = re.search(r'(?:name|value)\s*=\s*"([^"]+)"', args)
        m_val = re.search(r'havingValue\s*=\s*"([^"]+)"', args)
        if m_name:
            prop_name = m_name.group(1)
        if m_val:
            prop_val = m_val.group(1)
        elif kind == "Profile":
            m_prof = re.search(r'"([^"]+)"', args)
            prop_name = "spring.profiles.active"
            prop_val = m_prof.group(1) if m_prof else args.strip("()\" ")

        cls_text = ""
        lines = [int(t.get("line", "1") or 1), int(t.get("line", "1") or 1)]
        if cls and fi:
            cls_text = "\n".join(fi.lines[cls.start_line - 1 : cls.end_line])
            lines = [cls.start_line, cls.end_line]
        elif fi:
            cls_text = fi.text

        # Summarize security effect from class AST/text generically
        if ".permitAll()" in cls_text:
            effect = "permitAll / open (no authentication)"
            status_kind = "unguarded"
        else:
            protections: list[str] = []
            if re.search(r"\.(hasRole|hasAnyRole|hasAuthority)\(", cls_text):
                protections.append("role")
            elif ".authenticated()" in cls_text:
                protections.append("authenticated")
            if ".x509(" in cls_text:
                protections.append("X.509")
            if "Jwt" in cls_text or "oauth2" in cls_text.lower():
                protections.append("OAuth2/JWT")
            if protections:
                effect = f"protected ({' + '.join(protections)})"
                status_kind = "guarded"
            else:
                effect = "conditional security behavior"
                status_kind = "undetermined"

        cond_label = f"{prop_name} = {prop_val}" if prop_name and prop_val else (args or cls_name)
        branches.append(
            {
                "property_name": prop_name or "runtime.property",
                "condition_value": prop_val or args.strip("()\" "),
                "condition_label": cond_label,
                "effect": effect,
                "status_kind": status_kind,
                "class_name": cls_name,
                "file": t.get("file", ""),
                "lines": lines,
            }
        )
    return branches


def _contradiction_weight(ev: EvidenceItem) -> tuple[int, int]:
    """Higher tuple = higher deciding weight for headline/deciding badge."""
    role_rank = {
        EvidenceRole.CONTROL_MISSING: 3,
        EvidenceRole.CONTROL_INSUFFICIENT: 2,
        EvidenceRole.EXTERNAL_DEPENDENCY: 1,
    }.get(ev.role, 0)
    is_concrete_method = 1 if (ev.method and ev.method not in ("<config>", "<class>")) else 0
    return (role_rank, is_concrete_method)


def _control_short_label(ev: EvidenceItem) -> str:
    construct = ev.construct.strip()
    m = re.match(r"^([A-Z]\w+\.\w+)$", construct)
    if m:
        return m.group(1)
    call_fqn = re.search(r"\bCalls\s+([A-Z]\w+\.\w+)", ev.relationship or "")
    if call_fqn:
        return call_fqn.group(1)
    cls_stem = Path(ev.file).stem
    if ev.method and ev.method not in ("<class>", "<config>"):
        return f"{cls_stem}.{ev.method}"
    return construct[:54]


def _contradiction_node_label(ev: EvidenceItem, cwe: str) -> str:
    if ev.role == EvidenceRole.CONTROL_MISSING:
        if cwe in ("862", "285"):
            return "no authorization check"
        if cwe == "306":
            return "no authentication check"
        if cwe == "22":
            return "no path containment check"
        if cwe == "798":
            return "hardcoded credential literal"
        return "missing security control"
    rel = ev.relationship.lower()
    if "concat" in rel or "sql" in rel:
        return "unparameterized SQL concatenation"
    if "unescaped" in rel or "html" in rel:
        return "unescaped HTML field"
    if "protocol-relative" in rel or "substring" in rel or "suffix" in rel or "prefix" in rel and cwe == "601":
        return "weak redirect host check"
    if "prefix" in rel and cwe == "22":
        return "weak prefix check (no canonicalize)"
    if "mask" in rel or "tostring" in rel:
        return "raw sensitive field in logs"
    if "filename" in rel or "upload" in rel or "magic" in rel:
        return "unvalidated upload filename/content"
    return (ev.relationship.split(".")[0][:48] or "insufficient control").strip()


def _select_deciding_and_headline(
    finding: Finding,
    result: InvestigationResult,
    conditional_branches: list[dict[str, Any]],
) -> tuple[str, list[str]]:
    """Build 1-2 plain-English headline sentences and pick deciding evidence IDs."""
    rec = result.recommendation
    evidence = result.evidence

    if rec == Recommendation.LIKELY_VALID_DEFECT:
        contra = [ev for ev in evidence if ev.stance == EvidenceStance.CONTRADICTS_FP]
        if contra:
            contra_sorted = sorted(contra, key=_contradiction_weight, reverse=True)
            top = contra_sorted[0]
            deciding_ids = [ev.id for ev in contra_sorted if _contradiction_weight(ev) == _contradiction_weight(top)]

            # Look for matching guarded sibling to produce comparative headline
            supports = [ev for ev in evidence if ev.stance == EvidenceStance.SUPPORTS_FP and ev.role == EvidenceRole.CONTROL_PRESENT]
            if top.role == EvidenceRole.CONTROL_MISSING and len(result.execution_paths) >= 2:
                unguarded_path = next(
                    (p for p in result.execution_paths if any(fqn.endswith("." + (top.method or "")) for fqn in p[:-1])),
                    None,
                )
                if unguarded_path and supports:
                    caller_fqn = unguarded_path[-2] if len(unguarded_path) >= 2 else unguarded_path[0]
                    sink_fqn = unguarded_path[-1]
                    # Find guarded control class and sibling method name
                    impl_ev = next((s for s in supports if "." in s.construct and Path(s.file).stem in s.construct), supports[0])
                    call_ev = next((s for s in supports if s.method and s.method != impl_ev.method), supports[0])
                    ctrl_name = Path(impl_ev.file).stem if impl_ev else "security"
                    sib_method = call_ev.method if call_ev and call_ev.method else "the sibling endpoint"
                    headline = (
                        f"{caller_fqn} reaches {sink_fqn} without the {ctrl_name} check "
                        f"that {sib_method}() performs."
                    )
                    return headline, deciding_ids

            loc = f"{Path(top.file).name}" + (f".{top.method}()" if top.method and not top.method.startswith("<") else "")
            if top.lines:
                loc += f" (line {top.lines[0]})" if len(set(top.lines)) == 1 else f" (lines {top.lines[0]}–{top.lines[-1]})"
            rel_s = top.relationship.rstrip(".")
            why_s = top.why_it_matters.rstrip(".")
            headline = f"{loc}: {rel_s}. {why_s}." if why_s and why_s.lower() not in rel_s.lower() else f"{loc}: {rel_s}."
            return headline, deciding_ids

        return f"Verified defect indicators prevent treating {finding.file_name} as a false positive.", []

    if rec == Recommendation.LIKELY_FALSE_POSITIVE:
        supports = [ev for ev in evidence if ev.stance == EvidenceStance.SUPPORTS_FP and ev.role == EvidenceRole.CONTROL_PRESENT]
        if supports:
            # Prefer concrete policy/sanitizer/filter implementation or non-generic line
            supports_ranked = sorted(
                supports,
                key=lambda e: (
                    1 if e.file != finding.file_name else 0,
                    1 if (e.method and not e.method.startswith("<")) else 0,
                ),
                reverse=True,
            )
            main_ev = supports_ranked[0]
            deciding_ids = [ev.id for ev in supports[:2]]
            ctrl_label = _control_short_label(main_ev)
            line_txt = f"line {main_ev.lines[0]}" if main_ev.lines and len(set(main_ev.lines)) == 1 else (
                f"lines {main_ev.lines[0]}–{main_ev.lines[-1]}" if main_ev.lines else "verified source"
            )
            rel_s = main_ev.relationship.rstrip(".")
            headline = (
                f"Verified control {ctrl_label} in {Path(main_ev.file).name} ({line_txt}): {rel_s}."
            )
            return headline, deciding_ids

        return f"Verified controls protect the flagged location in {finding.file_name} across all traced paths.", []

    # NEEDS_MORE_EVIDENCE
    needs_ev = [ev for ev in evidence if ev.stance == EvidenceStance.NEEDS_EVIDENCE]
    deciding_ids = [ev.id for ev in needs_ev[:2]]
    mi = result.missing_information
    if conditional_branches and "EG-RUNTIME-TOGGLE" in result.evidence_gaps:
        prop_name = conditional_branches[0]["property_name"]
        vals = " vs ".join(b["condition_value"] for b in conditional_branches)
        headline = (
            f"Outcome depends on runtime property {prop_name} ({vals}), "
            "whose actual deployed value is not present in the snapshot."
        )
        return headline, deciding_ids

    first_missing = (
        (mi.configuration[0] if mi.configuration else None)
        or (mi.code[0] if mi.code else None)
        or (mi.dependency[0] if mi.dependency else None)
        or (mi.runtime_context[0] if mi.runtime_context else None)
    )
    if first_missing:
        headline = f"Manual verification required: {first_missing.rstrip('.')}."
        return headline, deciding_ids

    if needs_ev:
        headline = f"{needs_ev[0].relationship.rstrip('.')}. {needs_ev[0].why_it_matters.rstrip('.')}."
        return headline, deciding_ids

    return "Evidence is inconclusive; human review is needed before closing or escalating.", []


def _build_path_views(
    finding: Finding,
    result: InvestigationResult,
    index: Optional[CodeIndex],
    conditional_branches: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build per-path node chains (entry/service/control/missing/sink/condition) with clickable file+lines."""
    fqn_to_method = {}
    if index is not None:
        for mlist in index.methods_by_fqn.values():
            for m in mlist:
                fqn_to_method[m.fqn] = m

    def _method_loc(fqn: str) -> tuple[str, list[int], str]:
        m = fqn_to_method.get(fqn)
        if m:
            sub = ", ".join(m.url_paths) if m.url_paths else ""
            return m.file, [m.start_line, m.end_line], sub
        # Match evidence fallback
        for ev in result.evidence:
            if ev.method and fqn.endswith("." + ev.method):
                return ev.file, (ev.lines or [1, 1]), ""
        return finding.file_name, [finding.start_line, finding.end_line], ""

    supports_controls = [
        ev for ev in result.evidence
        if ev.stance == EvidenceStance.SUPPORTS_FP and ev.role == EvidenceRole.CONTROL_PRESENT
    ]
    contradict_controls = [
        ev for ev in result.evidence
        if ev.stance == EvidenceStance.CONTRADICTS_FP
        and ev.role in (EvidenceRole.CONTROL_MISSING, EvidenceRole.CONTROL_INSUFFICIENT)
    ]
    needs_controls = [
        ev for ev in result.evidence
        if ev.stance == EvidenceStance.NEEDS_EVIDENCE or ev.role == EvidenceRole.EXTERNAL_DEPENDENCY
    ]

    # Identify pre-controller servlet filters / SecurityFilterChain controls
    filter_controls = [
        ev for ev in supports_controls
        if "filter" in ev.file.lower() or "securityconfig" in ev.file.lower() or "Filter" in ev.construct
    ]

    views: list[dict[str, Any]] = []
    paths = result.execution_paths

    if not paths:
        # Unreachable or field/config finding with no path
        if any(rr.rule_id == "FPR-DEAD-01" and rr.matched for rr in result.rule_results):
            ev_dead = next((ev for ev in supports_controls), None)
            nodes = [
                {
                    "label": f"{Path(finding.file_name).stem} (unreachable)",
                    "kind": "control",
                    "sublabel": "No callers or entry points",
                    "file": ev_dead.file if ev_dead else finding.file_name,
                    "lines": (ev_dead.lines if ev_dead and ev_dead.lines else [finding.start_line, finding.end_line]),
                }
            ]
            views.append({"index": 1, "status": "Guarded", "status_class": "fp", "nodes": nodes, "fork": None})
        return views

    multi_path = len(paths) > 1
    for idx, path in enumerate(paths, start=1):
        path_str = " -> ".join(path)
        path_method_names = {fqn.split(".")[-1] for fqn in path}
        path_files = {_method_loc(fqn)[0] for fqn in path}

        # Determine path-specific contradictions
        non_sink_fqns = path[:-1] if len(path) >= 2 else path
        non_sink_methods = {fqn.split(".")[-1] for fqn in non_sink_fqns}
        sink_fqn = path[-1]
        sink_method_name = sink_fqn.split(".")[-1]
        sink_file = _method_loc(sink_fqn)[0]
        path_contra: list[EvidenceItem] = []
        for ev in contradict_controls:
            if not multi_path:
                path_contra.append(ev)
                continue
            rel = ev.relationship or ""
            # Exact traced path match, or method/file match on non-sink nodes, or flaw inside the sink method itself
            if " -> " in rel:
                if path_str in rel or all(fqn in rel for fqn in non_sink_fqns):
                    path_contra.append(ev)
            elif ev.method and ev.method in non_sink_methods and ev.file in path_files:
                path_contra.append(ev)
            elif ev.method == sink_method_name and ev.file == sink_file:
                path_contra.append(ev)
            elif any(fqn in rel for fqn in non_sink_fqns):
                path_contra.append(ev)

        # Determine path-specific supporting controls
        path_supports: list[EvidenceItem] = []
        for ev in supports_controls:
            if ev in filter_controls:
                path_supports.append(ev)
                continue
            if not multi_path:
                path_supports.append(ev)
                continue
            rel = ev.relationship or ""
            if " -> " in rel:
                if path_str in rel or all(fqn in rel for fqn in non_sink_fqns):
                    path_supports.append(ev)
            elif (ev.method and ev.method in path_method_names and ev.file in path_files) or any(
                fqn in rel for fqn in non_sink_fqns
            ):
                path_supports.append(ev)

        # Include downstream helper implementations referenced by a path control (e.g., AccessPolicy, Masker)
        expanded_supports = list(path_supports)
        for ps in path_supports:
            for ev in supports_controls:
                if ev not in expanded_supports and ev.file != ps.file and ev.file not in path_files:
                    if Path(ev.file).stem in ps.relationship or Path(ev.file).stem in ps.construct:
                        expanded_supports.append(ev)

        # Pick strongest implementation evidence for control node label & target lines
        chosen_ctrl: Optional[EvidenceItem] = None
        if expanded_supports and not path_contra:
            ranked_ctrl = sorted(
                expanded_supports,
                key=lambda e: (
                    1 if (e.method and e.method != "<class>" and Path(e.file).stem in _control_short_label(e)) else 0,
                    1 if e.file not in path_files else 0,
                    1 if (e.lines and len(e.lines) == 2 and e.lines[1] > e.lines[0]) else 0,
                ),
                reverse=True,
            )
            chosen_ctrl = ranked_ctrl[0]

        nodes: list[dict[str, Any]] = []
        fork: Optional[dict[str, Any]] = None

        # Pre-entry filter control node if applicable
        if chosen_ctrl and chosen_ctrl in filter_controls and not path_contra:
            nodes.append(
                {
                    "label": _control_short_label(chosen_ctrl),
                    "kind": "control",
                    "sublabel": "Filter / security boundary",
                    "file": chosen_ctrl.file,
                    "lines": chosen_ctrl.lines or [1, 1],
                }
            )

        for p_idx, fqn in enumerate(path):
            f_file, f_lines, f_sub = _method_loc(fqn)
            if p_idx == 0:
                kind = "entry"
            elif p_idx == len(path) - 1:
                kind = "sink"
            else:
                kind = "service"

            # Insert missing/contradiction or non-filter control node right before the sink (for len >= 2)
            if p_idx == len(path) - 1 and len(path) >= 2:
                if path_contra:
                    top_c = sorted(path_contra, key=_contradiction_weight, reverse=True)[0]
                    nodes.append(
                        {
                            "label": _contradiction_node_label(top_c, finding.primary_cwe),
                            "kind": "missing",
                            "sublabel": top_c.construct[:48],
                            "file": top_c.file,
                            "lines": top_c.lines or [1, 1],
                        }
                    )
                elif chosen_ctrl and chosen_ctrl not in filter_controls:
                    nodes.append(
                        {
                            "label": _control_short_label(chosen_ctrl),
                            "kind": "control",
                            "sublabel": "Verified control",
                            "file": chosen_ctrl.file,
                            "lines": chosen_ctrl.lines or [1, 1],
                        }
                    )
                elif needs_controls and not conditional_branches:
                    gap_ev = needs_controls[0]
                    short_sym = _control_short_label(gap_ev)
                    if len(short_sym) > 36:
                        short_sym = Path(gap_ev.file).stem
                    nodes.append(
                        {
                            "label": f"unresolved: {short_sym}",
                            "kind": "condition",
                            "sublabel": "Unavailable in snapshot",
                            "file": gap_ev.file,
                            "lines": gap_ev.lines or [1, 1],
                        }
                    )

            nodes.append(
                {
                    "label": fqn,
                    "kind": kind,
                    "sublabel": f_sub or ("Flagged sink" if kind == "sink" else ("HTTP / Bean entry" if kind == "entry" else "Service step")),
                    "file": f_file,
                    "lines": f_lines,
                }
            )

        # Single-method path (e.g. Controller handles sink directly or conditional security config)
        if len(path) == 1:
            if conditional_branches:
                fork = {
                    "property_name": conditional_branches[0]["property_name"],
                    "actual_value": "unknown (missing from snapshot)",
                    "branches": conditional_branches,
                }
            elif path_contra:
                top_c = sorted(path_contra, key=_contradiction_weight, reverse=True)[0]
                nodes.append(
                    {
                        "label": _contradiction_node_label(top_c, finding.primary_cwe),
                        "kind": "missing",
                        "sublabel": top_c.construct[:48],
                        "file": top_c.file,
                        "lines": top_c.lines or [1, 1],
                    }
                )
            elif chosen_ctrl and chosen_ctrl not in filter_controls:
                nodes.append(
                    {
                        "label": _control_short_label(chosen_ctrl),
                        "kind": "control",
                        "sublabel": "Verified control",
                        "file": chosen_ctrl.file,
                        "lines": chosen_ctrl.lines or [1, 1],
                    }
                )
            elif needs_controls:
                gap_ev = needs_controls[0]
                nodes.append(
                    {
                        "label": f"unresolved: {gap_ev.construct[:38]}",
                        "kind": "condition",
                        "sublabel": "Unavailable in snapshot",
                        "file": gap_ev.file,
                        "lines": gap_ev.lines or [1, 1],
                    }
                )

        # Determine path status
        if fork:
            status, status_class = "Undetermined", "nme"
        elif path_contra:
            status, status_class = "Unguarded", "valid"
        elif chosen_ctrl and result.recommendation != Recommendation.NEEDS_MORE_EVIDENCE:
            status, status_class = "Guarded", "fp"
        elif needs_controls or result.recommendation == Recommendation.NEEDS_MORE_EVIDENCE:
            status, status_class = "Undetermined", "nme"
        elif chosen_ctrl:
            status, status_class = "Guarded", "fp"
        else:
            status, status_class = "Undetermined", "nme"

        views.append(
            {
                "index": idx,
                "status": status,
                "status_class": status_class,
                "nodes": nodes,
                "fork": fork,
            }
        )

    return views


def _build_plain_summary(
    finding: Finding,
    result: InvestigationResult,
    headline: str,
) -> dict[str, str]:
    scanner_saw = (
        f"The scanner flagged {Path(finding.file_name).name} (lines {finding.start_line}–{finding.end_line}) "
        f"for CWE-{finding.primary_cwe} ({finding.cwe_name}, {finding.scanner_severity} severity)."
    )

    if result.execution_paths:
        n_paths = len(result.execution_paths)
        entry_list = ", ".join(p[0] for p in result.execution_paths[:2])
        if n_paths > 2:
            entry_list += f" (+{n_paths - 2} more)"
        controls_present = [ev for ev in result.evidence if ev.stance == EvidenceStance.SUPPORTS_FP]
        contra_present = [ev for ev in result.evidence if ev.stance == EvidenceStance.CONTRADICTS_FP]
        if controls_present and not contra_present and not result.evidence_gaps:
            code_behavior = (
                f"AST call-graph tracing found {n_paths} reachable path(s) from {entry_list}, "
                "and every path enforces the required security check before reaching the flagged operation."
            )
        elif contra_present and controls_present:
            code_behavior = (
                f"AST tracing inspected {n_paths} path(s) from {entry_list}; "
                "while some code paths include protective checks, at least one reachable path misses or weakens them."
            )
        elif contra_present:
            code_behavior = (
                f"AST tracing followed execution from {entry_list} to the flagged operation and confirmed "
                "that untrusted input or credentials reach the sink without sufficient protection."
            )
        else:
            code_behavior = (
                f"AST tracing mapped {n_paths} path(s) from {entry_list}, "
                "but full verification is blocked by missing code or deployment configuration outside the snapshot."
            )
    else:
        code_behavior = (
            "Static call-graph analysis found no active runtime entry point reaching the flagged code in this snapshot."
        )

    return {
        "scanner_saw": scanner_saw,
        "code_behavior": code_behavior,
        "deciding_fact": headline,
        "next_action": result.recommended_next_action,
    }


def _build_historical_views(
    historical_context: list[HistoricalComparison],
    code_legend: dict[str, str],
) -> list[dict[str, Any]]:
    views: list[dict[str, Any]] = []
    for hc in historical_context:
        raw_exp = hc.explanation or ""
        tags = sorted(set(_CODE_TAG_RE.findall(raw_exp)))
        # Clean inline parenthetical code lists from the plain sentence
        cleaned = re.sub(r"\s*\((?:(?:CD|EG|FPR)-[A-Z0-9-]+(?:,\s*)?)+\)", "", raw_exp)
        cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
        if hc.relation == "CONTRASTS" and hc.historical_disposition == "LIKELY_FALSE_POSITIVE":
            plain = f"Same weakness, but unlike {hc.case_id}, {cleaned[0].lower() + cleaned[1:] if cleaned else 'this finding lacks the deciding protection.'}"
        elif hc.relation == "SUPPORTS" and hc.historical_disposition == "LIKELY_VALID_DEFECT":
            plain = f"Same weakness and failure pattern as {hc.case_id}: {hc.relevant_pattern}"
        elif hc.relation == "SUPPORTS" and hc.historical_disposition == "LIKELY_FALSE_POSITIVE":
            plain = f"Same weakness as {hc.case_id}, and the same deciding control is verified in the snapshot."
        else:
            plain = cleaned or f"Compared against {hc.case_id} ({hc.historical_disposition})."

        views.append(
            {
                "case_id": hc.case_id,
                "similarity": hc.similarity,
                "historical_disposition": hc.historical_disposition,
                "relevant_pattern": hc.relevant_pattern,
                "relation": hc.relation,
                "explanation_plain": plain,
                "code_tags": [{"code": t, "tip": code_legend.get(t, "")} for t in tags],
            }
        )
    return views


def _build_actionable_missing(
    finding: Finding,
    result: InvestigationResult,
    conditional_branches: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build actionable missing-information cards, omitting empty categories."""
    mi = result.missing_information
    cards: list[dict[str, Any]] = []

    # Configuration gaps
    if mi.configuration:
        if conditional_branches:
            prop_name = conditional_branches[0]["property_name"]
            vals = [b["condition_value"] for b in conditional_branches]
            outcomes_desc = "; ".join(
                f"{prop_name} = {b['condition_value']} → {b['effect']}"
                for b in conditional_branches
            )
            vals_q = " or ".join(vals)
            cards.append(
                {
                    "category": "configuration",
                    "category_label": "Runtime Configuration",
                    "what_missing": f"Deployed value for property `{prop_name}` (plus active Spring profiles)",
                    "why_decides": f"Selects which security configuration bean governs the endpoint in {finding.file_name}.",
                    "possible_outcomes": outcomes_desc,
                    "team_question": f"Which value of {prop_name} is set in production: {vals_q}?",
                }
            )
        else:
            for item in mi.configuration:
                cards.append(
                    {
                        "category": "configuration",
                        "category_label": "Runtime Configuration",
                        "what_missing": item,
                        "why_decides": "Runtime configuration governs whether the security policy or sanitizer is active in production.",
                        "possible_outcomes": "Safe/strict setting → LIKELY_FALSE_POSITIVE; permissive or disabled setting → LIKELY_VALID_DEFECT.",
                        "team_question": f"What is the production configuration value for: {item} (repo: {finding.repository_name})?",
                    }
                )

    # Code gaps
    for item in mi.code:
        m_iface = re.search(r"`([^`]+)`", item)
        target_sym = m_iface.group(1) if m_iface else finding.file_name
        cards.append(
            {
                "category": "code",
                "category_label": "Missing Source / Implementation",
                "what_missing": item,
                "why_decides": "The sink delegates execution to an interface or component whose implementation is absent from this snapshot.",
                "possible_outcomes": (
                    f"If `{target_sym}` binds parameters / enforces access checks → LIKELY_FALSE_POSITIVE; "
                    "if it concatenates input or omits checks → LIKELY_VALID_DEFECT."
                ),
                "team_question": f"Please provide the production implementation source for `{target_sym}` in {finding.repository_name}.",
            }
        )

    # Dependency gaps
    if mi.dependency:
        dep_names = ", ".join(mi.dependency[:3])
        if len(mi.dependency) > 3:
            dep_names += f" (+{len(mi.dependency) - 3} more)"
        cards.append(
            {
                "category": "dependency",
                "category_label": "External Library / Dependency",
                "what_missing": dep_names,
                "why_decides": "Security enforcement or sanitization relies on an external package whose internals cannot be verified locally.",
                "possible_outcomes": (
                    "If the library enforces per-resource authorization or strict encoding → LIKELY_FALSE_POSITIVE; "
                    "if it skips strict checks or accepts raw input → LIKELY_VALID_DEFECT."
                ),
                "team_question": f"Can the app team confirm the behavior or share source/docs for {dep_names} used in {finding.file_name}?",
            }
        )

    # Runtime context gaps
    for item in mi.runtime_context:
        if "not found in inventory" in item.lower():
            why_d = "Application exposure, hosting zone, and data sensitivity cannot be verified without the inventory entry."
            possible = "Internal/isolated exposure may reduce exploitability; internet-facing regulated apps elevate priority."
            q = f"Can you confirm hosting zone, internet exposure, and data classification for repository {finding.repository_name}?"
        else:
            why_d = "Static snapshot evaluation cannot cross-check live Git commit history or runtime deployment flags."
            possible = "Verify the analyzed code snapshot matches the currently deployed release branch."
            q = f"Does snapshot branch '{finding.branch_name or 'main'}' (commit {finding.commit_hash or 'unknown'}) match production for {finding.repository_name}?"
        cards.append(
            {
                "category": "runtime_context",
                "category_label": "Runtime & Deployment Context",
                "what_missing": item,
                "why_decides": why_d,
                "possible_outcomes": possible,
                "team_question": q,
            }
        )

    return cards


def _format_audit_events(audit_events: list[AuditEventRecord]) -> list[dict[str, Any]]:
    now = datetime.now(timezone.utc)
    rows: list[dict[str, Any]] = []
    for ev in audit_events:
        d = ev.details_json or {}
        et = ev.event_type
        if et == "analysis_completed":
            summary = f"FP {d.get('fp_confidence', '—')} · Ref {d.get('reference_score', '—')} · {d.get('recommendation', '—')}"
        elif et in ("decision_accepted", "decision_overridden", "decision_escalated"):
            act = d.get("action", "")
            disp = d.get("final_disposition", "")
            cmt = (d.get("comment") or "").strip()
            summary = f"{ev.actor} · {act} → {disp}" + (f' — "{cmt}"' if cmt else "")
        elif et == "config_changed":
            old_t = d.get("old_thresholds", {})
            new_t = d.get("new_thresholds", {})
            diffs = [f"{k}: {old_t.get(k)} → {new_t.get(k)}" for k in new_t if old_t.get(k) != new_t.get(k)]
            summary = "Thresholds updated (" + (", ".join(diffs) or "unchanged") + ")"
        elif et == "report_exported":
            summary = f"Exported {str(d.get('format', '')).upper()} evidence package"
        elif et == "analysis_started":
            summary = "Investigation started"
        elif et == "analysis_failed":
            summary = f"Failed: {d.get('error', 'unknown error')}"
        elif et == "recommendation_edited":
            summary = f"Reviewer edited explanation ({d.get('edited_explanation_length', 0)} chars)"
        elif et == "llm_claim_rejected":
            summary = f"Rejected {d.get('rejected_count', 0)} unverified LLM claim(s)"
        else:
            summary = ", ".join(f"{k}={v}" for k, v in d.items()) or et

        rows.append(
            {
                "id": ev.id,
                "ts": ev.ts,
                "ts_relative": _relative_time(ev.ts, now),
                "actor": ev.actor,
                "event_type": ev.event_type,
                "summary": summary,
                "details_pretty": json.dumps(d, indent=2, sort_keys=True),
                "result_hash": ev.result_hash,
            }
        )
    return rows


def build_walkthrough_view_model(
    finding: Finding,
    app_ctx: AppContext,
    rule: Optional[ScannerRule],
    result: Optional[InvestigationResult],
    decision: Optional[ReviewDecisionRecord],
    audit_events: list[AuditEventRecord],
    snapshot_loader: Optional[SnapshotLoader],
    engine_cfg: EngineConfig,
) -> dict[str, Any]:
    """Assemble all UI-ready summary, path-node, evidence-stance, missing-info, and audit structures."""
    legend = build_code_legend(engine_cfg)
    audit_views = _format_audit_events(audit_events)

    # Non-empty metadata pairs (hide empty optional fields instead of "not provided")
    meta_fields: list[dict[str, str]] = [
        {"label": "Repository", "value": finding.repository_name + (f" ({finding.application_id})" if finding.application_id else "")},
        {"label": "Flagged Location", "value": f"{finding.file_name} (lines {finding.start_line}–{finding.end_line})", "code": "1"},
        {"label": "CWE", "value": f"CWE-{finding.primary_cwe} — {finding.cwe_name}"},
        {"label": "Scanner Rule / Severity", "value": f"{finding.scanner_rule_id} · {finding.scanner_severity} · conf: {finding.scanner_confidence}"},
    ]
    if finding.branch_name or finding.commit_hash:
        parts = [p for p in [finding.branch_name, finding.commit_hash] if p]
        meta_fields.append({"label": "Branch / Commit", "value": " · ".join(parts)})
    if finding.title:
        meta_fields.append({"label": "Title", "value": finding.title})
    if finding.affected_version:
        meta_fields.append({"label": "Affected Version", "value": finding.affected_version})
    if finding.remediation:
        meta_fields.append({"label": "Scanner Remediation", "value": finding.remediation})

    if result is None:
        return {
            "analyzed": False,
            "headline": "",
            "recommendation_subtitle": "",
            "deciding_evidence_ids": [],
            "path_views": [],
            "conditional_branches": [],
            "plain_summary": None,
            "technical_details": None,
            "code_legend": legend,
            "evidence_sorted": [],
            "evidence_counts": {"all": 0, "contradicts": 0, "supports": 0, "needs": 0, "neutral": 0},
            "historical_views": [],
            "missing_items_actionable": [],
            "audit_views": audit_views,
            "metadata_fields": meta_fields,
        }

    index = _load_snapshot_index(finding, snapshot_loader)
    conditional_branches = (
        _extract_conditional_branches(index) if "EG-RUNTIME-TOGGLE" in result.evidence_gaps else []
    )
    headline, deciding_ids = _select_deciding_and_headline(finding, result, conditional_branches)
    path_views = _build_path_views(finding, result, index, conditional_branches)
    plain_summary = _build_plain_summary(finding, result, headline)

    # Sort evidence: CONTRADICTS_FP -> SUPPORTS_FP -> NEEDS_EVIDENCE -> NEUTRAL
    deciding_set = set(deciding_ids)
    sorted_ev = sorted(result.evidence, key=lambda e: (_STANCE_ORDER.get(e.stance, 9), e.id))
    counts = {"all": len(sorted_ev), "contradicts": 0, "supports": 0, "needs": 0, "neutral": 0}
    evidence_sorted: list[dict[str, Any]] = []
    for ev in sorted_ev:
        grp = _STANCE_GROUP.get(ev.stance, "neutral")
        counts[grp] = counts.get(grp, 0) + 1
        evidence_sorted.append(
            {
                "item": ev,
                "stance_group": grp,
                "is_deciding": ev.id in deciding_set,
            }
        )

    historical_views = _build_historical_views(result.historical_context, legend)
    missing_actionable = _build_actionable_missing(finding, result, conditional_branches)

    technical_details = {
        "rule_ids": [
            {"code": rr.rule_id, "tip": legend.get(rr.rule_id, ""), "matched": rr.matched, "partial": rr.partial, "summary": rr.summary}
            for rr in result.rule_results
        ],
        "contradictions": [{"code": c, "tip": legend.get(c, "")} for c in result.contradictions],
        "evidence_gaps": [{"code": g, "tip": legend.get(g, "")} for g in result.evidence_gaps],
        "config_hash": result.config_hash,
        "result_hash": result.result_hash,
    }

    return {
        "analyzed": True,
        "headline": headline,
        "recommendation_subtitle": REC_SUBTITLE.get(result.recommendation, result.recommendation.value),
        "deciding_evidence_ids": deciding_ids,
        "path_views": path_views,
        "conditional_branches": conditional_branches,
        "plain_summary": plain_summary,
        "technical_details": technical_details,
        "code_legend": legend,
        "evidence_sorted": evidence_sorted,
        "evidence_counts": counts,
        "historical_views": historical_views,
        "missing_items_actionable": missing_actionable,
        "audit_views": audit_views,
        "metadata_fields": meta_fields,
    }
