"""Ingestion and schema validation for per-case JSONs, CSV dumps, and JSON dumps."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from triagelens.models import Finding, HistoricalCase, IngestReport, ScannerRule

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
VALID_CONFIDENCES = {"low", "medium", "high"}


def _none_if_blank(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, str) and val.strip() == "":
        return None
    return val


def _normalize_row(raw: dict[str, Any], index_label: str) -> Finding:
    finding_id = _none_if_blank(raw.get("finding_id") or raw.get("id"))
    if not finding_id:
        raise ValueError(f"{index_label}: missing finding_id")

    file_name = _none_if_blank(raw.get("file_name") or raw.get("file_path") or raw.get("file"))
    if not file_name:
        raise ValueError(f"{index_label} ({finding_id}): missing file_name/file_path")

    primary_cwe = _none_if_blank(raw.get("primary_cwe") or raw.get("cwe"))
    if primary_cwe is None:
        raise ValueError(f"{index_label} ({finding_id}): missing primary_cwe")
    primary_cwe = str(primary_cwe).upper().replace("CWE-", "").strip()

    try:
        start_line = int(raw.get("start_line") or raw.get("line_number") or raw.get("line") or 0)
        end_line = int(raw.get("end_line") or start_line)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{index_label} ({finding_id}): invalid line number") from exc

    if start_line <= 0 or end_line < start_line:
        raise ValueError(f"{index_label} ({finding_id}): invalid line range {start_line}-{end_line}")

    severity = str(raw.get("scanner_severity") or raw.get("severity") or "MEDIUM").strip().upper()
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"{index_label} ({finding_id}): unsupported severity '{severity}'")

    conf = str(raw.get("scanner_confidence") or raw.get("confidence") or "medium").strip().lower()
    if conf not in VALID_CONFIDENCES:
        conf = "medium"

    repo_name = str(raw.get("repository_name") or raw.get("application_id") or "unknown-repo").strip()
    rule_id = str(raw.get("scanner_rule_id") or raw.get("rule_id") or f"CWE-{primary_cwe}-SYNTH").strip()
    source_folder = str(raw.get("source_code_folder") or f"03_source_code/{finding_id}").strip()

    return Finding(
        finding_id=str(finding_id).strip(),
        application_id=_none_if_blank(raw.get("application_id")),
        component_id=_none_if_blank(raw.get("component_id")),
        repository_name=repo_name,
        branch_name=_none_if_blank(raw.get("branch_name") or raw.get("branch")),
        commit_hash=_none_if_blank(raw.get("commit_hash") or raw.get("commit")),
        repo_url=_none_if_blank(raw.get("repo_url")),
        scan_type=_none_if_blank(raw.get("scan_type")) or "SAST",
        primary_cwe=primary_cwe,
        cwe_name=str(raw.get("cwe_name") or f"CWE-{primary_cwe}").strip(),
        category_name=str(raw.get("category_name") or raw.get("category") or "Security").strip(),
        title=_none_if_blank(raw.get("title") or raw.get("vulnerability_title")),
        scanner_severity=severity,
        scanner_confidence=conf,
        scanner_rule_id=rule_id,
        scanner_message=str(raw.get("scanner_message") or raw.get("description") or "").strip(),
        file_name=str(file_name).strip(),
        start_line=start_line,
        end_line=end_line,
        affected_version=_none_if_blank(raw.get("affected_version")),
        remediation=_none_if_blank(raw.get("remediation") or raw.get("remediation_guidance")),
        source_code_folder=source_folder,
    )


def _dedupe_findings(rows: list[dict[str, Any]]) -> tuple[list[Finding], IngestReport]:
    accepted: list[Finding] = []
    errors: list[str] = []
    seen_keys: set[tuple[str, str, str, int, int, str]] = set()
    seen_ids: set[str] = set()
    deduplicated = 0

    for idx, raw in enumerate(rows, start=1):
        try:
            finding = _normalize_row(raw, f"row {idx}")
        except ValueError as exc:
            errors.append(str(exc))
            continue

        dedupe_key = (
            finding.repository_name,
            finding.source_code_folder,
            finding.file_name,
            finding.start_line,
            finding.end_line,
            finding.primary_cwe,
        )
        if finding.finding_id in seen_ids or dedupe_key in seen_keys:
            deduplicated += 1
            continue

        seen_ids.add(finding.finding_id)
        seen_keys.add(dedupe_key)
        accepted.append(finding)

    report = IngestReport(
        loaded=len(accepted),
        rejected=len(errors),
        deduplicated=deduplicated,
        errors=errors,
        finding_ids=[f.finding_id for f in accepted],
    )
    return accepted, report


def load_default_dataset(data_dir: Path) -> tuple[list[Finding], IngestReport]:
    vuln_dir = data_dir / "02_current_vulnerabilities"
    if not vuln_dir.exists():
        raise FileNotFoundError(f"Findings directory not found: {vuln_dir}")

    raw_rows: list[dict[str, Any]] = []
    for path in sorted(vuln_dir.glob("*.json")):
        raw_rows.append(json.loads(path.read_text(encoding="utf-8")))
    return _dedupe_findings(raw_rows)


def load_json_dump(content: bytes) -> tuple[list[Finding], IngestReport]:
    parsed = json.loads(content.decode("utf-8"))
    if isinstance(parsed, dict) and "findings" in parsed:
        rows = parsed["findings"]
    elif isinstance(parsed, dict):
        rows = [parsed]
    elif isinstance(parsed, list):
        rows = parsed
    else:
        raise ValueError("JSON dump must be an array of findings or an object with 'findings'")
    if not isinstance(rows, list):
        raise ValueError("'findings' must be a JSON array")
    return _dedupe_findings(rows)


def load_csv_dump(content: bytes) -> tuple[list[Finding], IngestReport]:
    text = content.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    rows = [dict(row) for row in reader]
    return _dedupe_findings(rows)


def load_scanner_rules(data_dir: Path) -> dict[str, ScannerRule]:
    rules_dir = data_dir / "05_scanner_rules"
    result: dict[str, ScannerRule] = {}
    if not rules_dir.exists():
        return result
    for path in sorted(rules_dir.glob("*.json")):
        rule = ScannerRule.model_validate_json(path.read_text(encoding="utf-8"))
        result[rule.rule_id] = rule
    return result


def load_historical_cases(data_dir: Path) -> list[HistoricalCase]:
    hist_dir = data_dir / "04_historical_cases"
    cases: list[HistoricalCase] = []
    if not hist_dir.exists():
        return cases
    for path in sorted(hist_dir.glob("*.json")):
        cases.append(HistoricalCase.model_validate_json(path.read_text(encoding="utf-8")))
    return cases


def export_findings_as_dump(findings: list[Finding]) -> dict[str, Any]:
    return {"findings": [f.model_dump(mode="json") for f in findings]}
