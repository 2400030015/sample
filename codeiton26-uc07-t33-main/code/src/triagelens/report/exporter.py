"""Export evidence packages in JSON, Markdown, and HTML print formats."""

from __future__ import annotations

from typing import Any, Optional
from triagelens.models import (
    AppContext,
    AuditEventRecord,
    Finding,
    InvestigationResult,
    ReviewDecisionRecord,
    ScannerRule,
)


def render_report_json(
    finding: Finding,
    app_ctx: AppContext,
    rule: Optional[ScannerRule],
    result: Optional[InvestigationResult],
    decision: Optional[ReviewDecisionRecord],
    audit_events: list[AuditEventRecord],
) -> dict[str, Any]:
    return {
        "finding": finding.model_dump(mode="json"),
        "application_context": app_ctx.model_dump(mode="json"),
        "scanner_rule": rule.model_dump(mode="json") if rule else None,
        "investigation_result": result.model_dump(mode="json") if result else None,
        "human_decision": decision.model_dump(mode="json") if decision else None,
        "audit_trail": [e.model_dump(mode="json") for e in audit_events],
    }


def render_report_markdown(
    finding: Finding,
    app_ctx: AppContext,
    rule: Optional[ScannerRule],
    result: Optional[InvestigationResult],
    decision: Optional[ReviewDecisionRecord],
    audit_events: list[AuditEventRecord],
) -> str:
    lines: list[str] = [
        f"# TriageLens Evidence Package — {finding.finding_id}",
        "",
        "## 1. Vulnerability Metadata",
        f"- **Repository:** `{finding.repository_name}`",
        f"- **Branch / Commit:** `{finding.branch_name or 'not provided'}` / `{finding.commit_hash or 'not provided'}`",
        f"- **File & Lines:** `{finding.file_name}:{finding.start_line}-{finding.end_line}`",
        f"- **CWE:** `CWE-{finding.primary_cwe}` ({finding.cwe_name})",
        f"- **Scanner Rule / Severity / Confidence:** `{finding.scanner_rule_id}` / `{finding.scanner_severity}` / `{finding.scanner_confidence}`",
        f"- **Scanner Message:** {finding.scanner_message}",
        "",
        "## 2. Application Context",
        f"- **App Name / Type:** {app_ctx.application_name or 'not provided'} ({app_ctx.app_type or 'not provided'})",
        f"- **Internet Exposure / Hosting Zone:** {app_ctx.internet_exposure or 'not provided'} / {app_ctx.hosting_zone or 'not provided'}",
        f"- **Data Classification:** {app_ctx.data_classification or 'not provided'}",
        "",
    ]

    if result:
        lines.extend([
            "## 3. Investigation Outcome & Scores",
            f"- **AI Recommendation:** `{result.recommendation.value}` (Confidence: `{result.confidence:.2f}`)",
            f"- **FP Confidence Score:** `{result.fp_confidence.score}/100` *(not an approval)*",
            f"- **Reference Completeness Score:** `{result.reference_score.score}/100` *(not an approval)*",
            f"- **Config Hash:** `{result.config_hash}` | **Result Hash:** `{result.result_hash}`",
            "",
            "### Technical Explanation",
            result.technical_explanation,
            "",
            "### FP Confidence Breakdown",
            "| Factor | Contribution | Running Total |",
            "|---|---|---|",
        ])
        for row in result.fp_confidence.breakdown:
            lines.append(f"| {row.factor} | {row.contribution:+d} | {row.running_total} |")
        lines.extend([
            "",
            "### Reference Score Breakdown",
            "| Factor | Contribution | Running Total |",
            "|---|---|---|",
        ])
        for row in result.reference_score.breakdown:
            lines.append(f"| {row.factor} | {row.contribution:+d} | {row.running_total} |")
        lines.extend([
            "",
            "## 4. Execution Paths",
        ])
        if result.execution_paths:
            for p in result.execution_paths:
                lines.append(f"- `{' -> '.join(p)}`")
        else:
            lines.append("- No complete entry-to-sink path traced.")

        lines.extend([
            "",
            "## 5. Verified Code Evidence",
            "| ID | File | Method / Lines | Role | Stance | Verified | Construct |",
            "|---|---|---|---|---|---|---|",
        ])
        for ev in result.evidence:
            lstr = f"{ev.lines[0]}-{ev.lines[-1]}" if ev.lines else "-"
            lines.append(f"| {ev.id} | `{ev.file}` | `{ev.method or '-'}`:{lstr} | {ev.role.value} | {ev.stance.value} | {ev.verified} | `{ev.construct}` |")

        lines.extend(["", "## 6. Historical Comparisons"])
        if result.historical_context:
            for hc in result.historical_context:
                lines.append(f"- **{hc.case_id}** (`{hc.historical_disposition}`) — **{hc.relation}**: {hc.explanation}")
        else:
            lines.append("- No relevant historical case for this CWE.")

        lines.extend(["", "## 7. Missing Information"])
        for cat, items in [
            ("Code", result.missing_information.code),
            ("Configuration", result.missing_information.configuration),
            ("Dependency", result.missing_information.dependency),
            ("Runtime Context", result.missing_information.runtime_context),
        ]:
            lines.append(f"- **{cat}:** {', '.join(items) if items else 'None'}")

    lines.extend(["", "## 8. Human Review Disposition"])
    if decision:
        lines.append(f"- **Reviewer:** {decision.reviewer}")
        lines.append(f"- **Action:** `{decision.action.value}` -> **Final Disposition:** `{decision.final_disposition}`")
        lines.append(f"- **Comment:** {decision.comment or 'None'}")
        lines.append(f"- **Decided At:** {decision.decided_at}")
    else:
        lines.append("- Pending human review (`HUMAN_REVIEW_PENDING` / no automated closure).")

    lines.extend(["", "## 9. Audit Trail"])
    for a in audit_events:
        lines.append(f"- `{a.ts}` | **{a.actor}** | `{a.event_type}` | `{a.result_hash or '-'}`")

    return "\n".join(lines) + "\n"
