"""SQLite persistence layer for findings, analysis runs, review decisions, and audit log."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from triagelens.models import (
    AuditEventRecord,
    Finding,
    InvestigationResult,
    InvestigationStatus,
    Recommendation,
    ReviewAction,
    ReviewDecisionRecord,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    application_id TEXT,
    component_id TEXT,
    repository_name TEXT NOT NULL,
    branch_name TEXT,
    commit_hash TEXT,
    repo_url TEXT,
    scan_type TEXT,
    primary_cwe TEXT NOT NULL,
    cwe_name TEXT NOT NULL,
    category_name TEXT NOT NULL,
    title TEXT,
    scanner_severity TEXT NOT NULL,
    scanner_confidence TEXT NOT NULL,
    scanner_rule_id TEXT NOT NULL,
    scanner_message TEXT NOT NULL,
    file_name TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    affected_version TEXT,
    remediation TEXT,
    source_code_folder TEXT NOT NULL,
    status TEXT NOT NULL,
    ai_recommendation TEXT,
    final_disposition TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    config_hash TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    llm_provider TEXT NOT NULL,
    result_json TEXT NOT NULL,
    result_hash TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(finding_id)
);

CREATE TABLE IF NOT EXISTS review_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    run_id INTEGER,
    reviewer TEXT NOT NULL,
    action TEXT NOT NULL,
    final_disposition TEXT NOT NULL,
    edited_explanation TEXT,
    comment TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(finding_id),
    FOREIGN KEY (run_id) REFERENCES analysis_runs(run_id)
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    finding_id TEXT,
    event_type TEXT NOT NULL,
    details_json TEXT NOT NULL,
    config_hash TEXT,
    result_hash TEXT
);
"""


class Database:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def upsert_finding(self, finding: Finding) -> None:
        now = utc_now()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT status, ai_recommendation, final_disposition FROM findings WHERE finding_id = ?",
                (finding.finding_id,),
            ).fetchone()
            status = existing["status"] if existing else finding.status.value
            ai_rec = existing["ai_recommendation"] if existing else (finding.ai_recommendation.value if finding.ai_recommendation else None)
            final_disp = existing["final_disposition"] if existing else finding.final_disposition
            conn.execute(
                """
                INSERT INTO findings (
                    finding_id, application_id, component_id, repository_name, branch_name, commit_hash,
                    repo_url, scan_type, primary_cwe, cwe_name, category_name, title,
                    scanner_severity, scanner_confidence, scanner_rule_id, scanner_message,
                    file_name, start_line, end_line, affected_version, remediation, source_code_folder,
                    status, ai_recommendation, final_disposition, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET
                    application_id=excluded.application_id,
                    component_id=excluded.component_id,
                    repository_name=excluded.repository_name,
                    branch_name=excluded.branch_name,
                    commit_hash=excluded.commit_hash,
                    repo_url=excluded.repo_url,
                    scan_type=excluded.scan_type,
                    primary_cwe=excluded.primary_cwe,
                    cwe_name=excluded.cwe_name,
                    category_name=excluded.category_name,
                    title=excluded.title,
                    scanner_severity=excluded.scanner_severity,
                    scanner_confidence=excluded.scanner_confidence,
                    scanner_rule_id=excluded.scanner_rule_id,
                    scanner_message=excluded.scanner_message,
                    file_name=excluded.file_name,
                    start_line=excluded.start_line,
                    end_line=excluded.end_line,
                    affected_version=excluded.affected_version,
                    remediation=excluded.remediation,
                    source_code_folder=excluded.source_code_folder,
                    updated_at=excluded.updated_at
                """,
                (
                    finding.finding_id, finding.application_id, finding.component_id, finding.repository_name,
                    finding.branch_name, finding.commit_hash, finding.repo_url, finding.scan_type,
                    finding.primary_cwe, finding.cwe_name, finding.category_name, finding.title,
                    finding.scanner_severity, finding.scanner_confidence, finding.scanner_rule_id,
                    finding.scanner_message, finding.file_name, finding.start_line, finding.end_line,
                    finding.affected_version, finding.remediation, finding.source_code_folder,
                    status, ai_rec, final_disp, now,
                ),
            )

    def _row_to_finding(self, row: sqlite3.Row) -> Finding:
        return Finding(
            finding_id=row["finding_id"],
            application_id=row["application_id"],
            component_id=row["component_id"],
            repository_name=row["repository_name"],
            branch_name=row["branch_name"],
            commit_hash=row["commit_hash"],
            repo_url=row["repo_url"],
            scan_type=row["scan_type"],
            primary_cwe=row["primary_cwe"],
            cwe_name=row["cwe_name"],
            category_name=row["category_name"],
            title=row["title"],
            scanner_severity=row["scanner_severity"],
            scanner_confidence=row["scanner_confidence"],
            scanner_rule_id=row["scanner_rule_id"],
            scanner_message=row["scanner_message"],
            file_name=row["file_name"],
            start_line=row["start_line"],
            end_line=row["end_line"],
            affected_version=row["affected_version"],
            remediation=row["remediation"],
            source_code_folder=row["source_code_folder"],
            status=InvestigationStatus(row["status"]),
            ai_recommendation=Recommendation(row["ai_recommendation"]) if row["ai_recommendation"] else None,
            final_disposition=row["final_disposition"],
            updated_at=row["updated_at"],
        )

    def list_findings(
        self,
        status: Optional[str] = None,
        cwe: Optional[str] = None,
        severity: Optional[str] = None,
        recommendation: Optional[str] = None,
    ) -> list[Finding]:
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        if cwe:
            clauses.append("primary_cwe = ?")
            params.append(cwe)
        if severity:
            clauses.append("scanner_severity = ?")
            params.append(severity)
        if recommendation:
            clauses.append("ai_recommendation = ?")
            params.append(recommendation)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(f"SELECT * FROM findings {where} ORDER BY finding_id ASC", params).fetchall()
        return [self._row_to_finding(r) for r in rows]

    def get_finding(self, finding_id: str) -> Optional[Finding]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
        return self._row_to_finding(row) if row else None

    def set_status(self, finding_id: str, status: InvestigationStatus) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE findings SET status = ?, updated_at = ? WHERE finding_id = ?",
                (status.value, utc_now(), finding_id),
            )

    def save_analysis_run(
        self,
        finding_id: str,
        started_at: str,
        finished_at: str,
        llm_provider: str,
        result: InvestigationResult,
    ) -> int:
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO analysis_runs (
                    finding_id, started_at, finished_at, config_hash, engine_version,
                    llm_provider, result_json, result_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    started_at,
                    finished_at,
                    result.config_hash,
                    result.engine_version,
                    llm_provider,
                    result.model_dump_json(),
                    result.result_hash,
                ),
            )
            run_id = int(cur.lastrowid)
            conn.execute(
                """
                UPDATE findings
                SET status = ?, ai_recommendation = ?, updated_at = ?
                WHERE finding_id = ?
                """,
                (
                    InvestigationStatus.HUMAN_REVIEW_PENDING.value,
                    result.recommendation.value,
                    finished_at,
                    finding_id,
                ),
            )
            return run_id

    def get_latest_result(self, finding_id: str) -> Optional[tuple[int, InvestigationResult]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT run_id, result_json FROM analysis_runs WHERE finding_id = ? ORDER BY run_id DESC LIMIT 1",
                (finding_id,),
            ).fetchone()
        if not row:
            return None
        return int(row["run_id"]), InvestigationResult.model_validate_json(row["result_json"])

    def get_latest_scores_map(self) -> dict[str, dict[str, Any]]:
        """Return {finding_id: {fp_score, ref_score, confidence}} for latest run of each finding."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT r.finding_id, r.result_json
                FROM analysis_runs r
                INNER JOIN (
                    SELECT finding_id, MAX(run_id) AS max_id
                    FROM analysis_runs
                    GROUP BY finding_id
                ) latest ON r.finding_id = latest.finding_id AND r.run_id = latest.max_id
                """
            ).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            try:
                data = json.loads(row["result_json"])
                out[row["finding_id"]] = {
                    "fp_score": int(data.get("fp_confidence", {}).get("score", 0)),
                    "ref_score": int(data.get("reference_score", {}).get("score", 0)),
                    "confidence": float(data.get("confidence", 0.0)),
                }
            except Exception:
                continue
        return out

    def get_latest_reviewers_map(self) -> dict[str, str]:
        """Return {finding_id: reviewer} for latest human decision of each finding."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT d.finding_id, d.reviewer
                FROM review_decisions d
                INNER JOIN (
                    SELECT finding_id, MAX(id) AS max_id
                    FROM review_decisions
                    GROUP BY finding_id
                ) latest ON d.finding_id = latest.finding_id AND d.id = latest.max_id
                """
            ).fetchall()
        return {row["finding_id"]: row["reviewer"] for row in rows}

    def save_review_decision(
        self,
        finding_id: str,
        run_id: Optional[int],
        reviewer: str,
        action: ReviewAction,
        final_disposition: str,
        comment: str,
        edited_explanation: Optional[str] = None,
    ) -> ReviewDecisionRecord:
        now = utc_now()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO review_decisions (
                    finding_id, run_id, reviewer, action, final_disposition, edited_explanation, comment, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (finding_id, run_id, reviewer, action.value, final_disposition, edited_explanation, comment, now),
            )
            dec_id = int(cur.lastrowid)
            conn.execute(
                "UPDATE findings SET status = ?, final_disposition = ?, updated_at = ? WHERE finding_id = ?",
                (InvestigationStatus.REVIEWED.value, final_disposition, now, finding_id),
            )
        return ReviewDecisionRecord(
            id=dec_id,
            finding_id=finding_id,
            run_id=run_id,
            reviewer=reviewer,
            action=action,
            final_disposition=final_disposition,
            edited_explanation=edited_explanation,
            comment=comment,
            decided_at=now,
        )

    def get_latest_decision(self, finding_id: str) -> Optional[ReviewDecisionRecord]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM review_decisions WHERE finding_id = ? ORDER BY id DESC LIMIT 1",
                (finding_id,),
            ).fetchone()
        if not row:
            return None
        return ReviewDecisionRecord(
            id=row["id"],
            finding_id=row["finding_id"],
            run_id=row["run_id"],
            reviewer=row["reviewer"],
            action=ReviewAction(row["action"]),
            final_disposition=row["final_disposition"],
            edited_explanation=row["edited_explanation"],
            comment=row["comment"],
            decided_at=row["decided_at"],
        )

    def append_audit_event(
        self,
        actor: str,
        event_type: str,
        finding_id: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
        config_hash: Optional[str] = None,
        result_hash: Optional[str] = None,
    ) -> AuditEventRecord:
        now = utc_now()
        details_obj = details or {}
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_events (ts, actor, finding_id, event_type, details_json, config_hash, result_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (now, actor, finding_id, event_type, json.dumps(details_obj, sort_keys=True), config_hash, result_hash),
            )
            eid = int(cur.lastrowid)
        return AuditEventRecord(
            id=eid,
            ts=now,
            actor=actor,
            finding_id=finding_id,
            event_type=event_type,
            details_json=details_obj,
            config_hash=config_hash,
            result_hash=result_hash,
        )

    def list_audit_events(self, finding_id: Optional[str] = None) -> list[AuditEventRecord]:
        with self._connect() as conn:
            if finding_id:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE finding_id = ? ORDER BY id DESC",
                    (finding_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT 200").fetchall()
        return [
            AuditEventRecord(
                id=r["id"],
                ts=r["ts"],
                actor=r["actor"],
                finding_id=r["finding_id"],
                event_type=r["event_type"],
                details_json=json.loads(r["details_json"]),
                config_hash=r["config_hash"],
                result_hash=r["result_hash"],
            )
            for r in rows
        ]
