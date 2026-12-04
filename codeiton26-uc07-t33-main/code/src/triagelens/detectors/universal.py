"""Universal FP detectors: dead/unreachable code (FPR-DEAD-01) and test-only path (FPR-TEST-01)."""

from __future__ import annotations

import re
from pathlib import Path

from triagelens.detectors.base import DetectionOutcome
from triagelens.investigate.tracer import InvestigationContext
from triagelens.models import EvidenceItem, EvidenceRole, EvidenceStance, RuleResult


def run_universal_detectors(ctx: InvestigationContext, outcome: DetectionOutcome) -> None:
    if ctx.flagged_file is None:
        return

    rel_path = ctx.flagged_file.file
    # 1. FPR-TEST-01: Test-only / fixture path
    is_test_path = bool(
        re.search(r"(^|/)src/test/", rel_path, re.I)
        or re.search(r"(^|/)test/", rel_path, re.I)
        or Path(rel_path).stem.endswith(("Test", "Tests", "Fixture", "TestFixture"))
    )
    has_test_profile = bool(
        ctx.flagged_class
        and any(a.name == "Profile" and "test" in a.args_text.lower() for a in ctx.flagged_class.annotations)
    )
    if is_test_path or has_test_profile:
        cls_name = ctx.flagged_class.name if ctx.flagged_class else Path(rel_path).stem
        referenced_from_prod = False
        for fname, fi in ctx.index.files.items():
            if fname == rel_path or re.search(r"(^|/)(src/)?test/", fname, re.I):
                continue
            if re.search(rf"\b{re.escape(cls_name)}\b", fi.text):
                referenced_from_prod = True
                break
        if not referenced_from_prod:
            ev_id = outcome.next_ev_id()
            line_no = ctx.flagged_class.start_line if ctx.flagged_class else 1
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=rel_path,
                    method="<class>",
                    lines=[line_no, line_no],
                    role=EvidenceRole.CONTROL_PRESENT,
                    construct=f"Test-scoped source {rel_path}",
                    relationship="Flagged code resides in a test path/profile and is not referenced from production code",
                    why_it_matters="Test fixtures and test-only code are excluded from production runtime artifacts.",
                    stance=EvidenceStance.SUPPORTS_FP,
                )
            )
            outcome.rule_results.append(
                RuleResult(
                    rule_id="FPR-TEST-01",
                    family="non_production_test_path",
                    matched=True,
                    evidence=[ev_id],
                    locations=[f"{rel_path}:{line_no}"],
                    assumptions=["Test sources and @Profile(\"test\") classes are excluded from production builds."],
                    summary="Flagged code is confined to test sources/fixtures with no production references.",
                )
            )
            return

    # 2. FPR-DEAD-01: Unreachable / dead code
    if ctx.flagged_methods and ctx.flagged_field is None:
        all_dead = True
        dead_targets = []
        for fm in ctx.flagged_methods:
            if fm.is_entry_point or fm.is_constructor or fm.is_override:
                all_dead = False
                break
            # Check if the class implements an interface and this method is part of it
            if ctx.flagged_class and ctx.flagged_class.interfaces:
                all_dead = False
                break
            if ctx.reverse_graph.get(fm.fqn):
                all_dead = False
                break
            # Also check raw text calls across other methods in case of dynamic receiver
            called_anywhere = False
            for fi in ctx.index.files.values():
                for c in fi.classes:
                    for m in c.methods:
                        if m.fqn == fm.fqn:
                            continue
                        if any(call.method_name == fm.name for call in m.calls):
                            called_anywhere = True
                            break
                    if called_anywhere:
                        break
                if called_anywhere:
                    break
            if called_anywhere:
                all_dead = False
                break
            dead_targets.append(fm)

        if all_dead and dead_targets:
            fm = dead_targets[0]
            ev_id = outcome.next_ev_id()
            outcome.evidence.append(
                EvidenceItem(
                    id=ev_id,
                    file=fm.file,
                    method=fm.name,
                    lines=[fm.start_line, fm.end_line],
                    role=EvidenceRole.CONTROL_PRESENT,
                    construct=f"Unreferenced method {fm.fqn}",
                    relationship="Flagged method has zero callers and is not an entry point or framework hook",
                    why_it_matters="Unreachable dead code cannot be triggered at runtime via any exposed endpoint or job.",
                    stance=EvidenceStance.SUPPORTS_FP,
                )
            )
            outcome.rule_results.append(
                RuleResult(
                    rule_id="FPR-DEAD-01",
                    family="unreachable_dead_code",
                    matched=True,
                    evidence=[ev_id],
                    locations=[f"{fm.file}:{fm.start_line}-{fm.end_line}"],
                    assumptions=["Repository snapshot includes all callers and framework entry points for this component."],
                    summary=f"Method {fm.fqn} has no callers or entry-point annotations in the snapshot.",
                )
            )

    # 3. FPR-DEP-01: Absent dependency or version mismatch (SCA findings with manifests)
    if (ctx.finding.scan_type or "").upper() == "SCA" and ctx.snapshot_dir is not None:
        manifests = [
            p for p in ("pom.xml", "build.gradle", "build.gradle.kts", "package.json")
            if (ctx.snapshot_dir / p).is_file()
        ]
        if manifests:
            comp = (ctx.finding.component_id or "").strip()
            ver = (ctx.finding.affected_version or "").strip()
            manifest_path = ctx.snapshot_dir / manifests[0]
            manifest_text = manifest_path.read_text(encoding="utf-8", errors="replace")
            if comp and (comp not in manifest_text or (ver and ver not in manifest_text)):
                outcome.rule_results.append(
                    RuleResult(
                        rule_id="FPR-DEP-01",
                        family="absent_dependency_or_version",
                        matched=True,
                        locations=[manifests[0]],
                        assumptions=[f"Build manifest {manifests[0]} accurately reflects deployed dependencies."],
                        summary=f"Component '{comp}' ({ver or 'any'}) is absent or mismatched in {manifests[0]}.",
                    )
                )
