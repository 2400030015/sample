"""FastAPI application entrypoint and REST/UI routes for TriageLens."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, Optional

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from triagelens import __version__
from triagelens.audit import AuditService
from triagelens.config_loader import load_engine_config
from triagelens.context import ContextEnricher
from triagelens.ingest import (
    export_findings_as_dump,
    load_csv_dump,
    load_default_dataset,
    load_historical_cases,
    load_json_dump,
    load_scanner_rules,
)
from triagelens.models import (
    IngestReport,
    InvestigationStatus,
    ReviewDecisionRequest,
)
from triagelens.pipeline import run_investigation
from triagelens.report import render_report_json, render_report_markdown
from triagelens.review import ReviewService
from triagelens.settings import Settings
from triagelens.snapshot import SnapshotLoader
from triagelens.storage import Database
from triagelens.storage.db import utc_now
from triagelens.view_model import build_walkthrough_view_model


_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _sort_findings_default(items: list[Any]) -> list[Any]:
    return sorted(
        items,
        key=lambda f: (_SEVERITY_ORDER.get((f.scanner_severity or "").upper(), 9), f.finding_id),
    )


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    cfg = settings or Settings.from_env()
    app = FastAPI(title="TriageLens", version=__version__, description="Explainable False Positive Investigator (UC07)")

    web_dir = Path(__file__).resolve().parent / "web"
    templates = Jinja2Templates(directory=str(web_dir / "templates"))
    app.mount("/static", StaticFiles(directory=str(web_dir / "static")), name="static")

    db = Database(cfg.db_path)
    audit = AuditService(db)
    review_service = ReviewService(db, audit)
    enricher = ContextEnricher(cfg.inventory_path)
    mutations_dir = cfg.variants_dir.parent / "mutations"
    snapshot_loader = SnapshotLoader([cfg.data_dir, cfg.variants_dir, mutations_dir])
    engine_cfg = load_engine_config(cfg.config_dir)
    scanner_rules = load_scanner_rules(cfg.data_dir)
    historical_cases = load_historical_cases(cfg.data_dir)

    batch_lock = threading.Lock()
    batch_state: dict[str, Any] = {"running": False, "total": 0, "completed": 0, "current": "", "elapsed_seconds": 0.0}

    # Auto-load bundled dataset on startup if DB is empty and data_dir exists
    if not db.list_findings() and (cfg.data_dir / "02_current_vulnerabilities").exists():
        findings, report = load_default_dataset(cfg.data_dir)
        for f in findings:
            db.upsert_finding(f)
        audit.record(
            actor="system",
            event_type="ingested",
            details={"source": "bundled_default", "loaded": report.loaded, "rejected": report.rejected},
            config_hash=engine_cfg.config_hash,
        )

    def _run_one(finding_id: str) -> dict[str, Any]:
        finding = db.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail=f"Finding not found: {finding_id}")

        started_at = utc_now()
        db.set_status(finding_id, InvestigationStatus.IN_PROGRESS)
        audit.record(
            actor="system",
            event_type="analysis_started",
            finding_id=finding_id,
            config_hash=engine_cfg.config_hash,
        )
        try:
            app_ctx = enricher.enrich(finding)
            rule = scanner_rules.get(finding.scanner_rule_id)
            result, rejected_claims = run_investigation(
                finding=finding,
                app_ctx=app_ctx,
                rule=rule,
                historical_cases=historical_cases,
                snapshot_loader=snapshot_loader,
                engine_cfg=engine_cfg,
                settings=cfg,
            )
            finished_at = utc_now()
            db.save_analysis_run(
                finding_id=finding_id,
                started_at=started_at,
                finished_at=finished_at,
                llm_provider=cfg.llm_provider,
                result=result,
            )
            if rejected_claims:
                audit.record(
                    actor="system",
                    event_type="llm_claim_rejected",
                    finding_id=finding_id,
                    details={"rejected_count": len(rejected_claims)},
                    config_hash=result.config_hash,
                    result_hash=result.result_hash,
                )
            audit.record(
                actor="system",
                event_type="analysis_completed",
                finding_id=finding_id,
                details={
                    "recommendation": result.recommendation.value,
                    "fp_confidence": result.fp_confidence.score,
                    "reference_score": result.reference_score.score,
                },
                config_hash=result.config_hash,
                result_hash=result.result_hash,
            )
            return result.model_dump(mode="json")
        except Exception as exc:
            db.set_status(finding_id, InvestigationStatus.NOT_STARTED)
            audit.record(
                actor="system",
                event_type="analysis_failed",
                finding_id=finding_id,
                details={"error": str(exc)},
                config_hash=engine_cfg.config_hash,
            )
            raise HTTPException(status_code=500, detail=f"Analysis failed for {finding_id}: {exc}") from exc

    def _run_batch(finding_ids: list[str]) -> None:
        t0 = time.monotonic()
        with batch_lock:
            batch_state["running"] = True
            batch_state["total"] = len(finding_ids)
            batch_state["completed"] = 0
            batch_state["current"] = ""
            batch_state["elapsed_seconds"] = 0.0
        try:
            for fid in finding_ids:
                with batch_lock:
                    batch_state["current"] = fid
                try:
                    _run_one(fid)
                except Exception:
                    pass
                with batch_lock:
                    batch_state["completed"] += 1
                    batch_state["elapsed_seconds"] = round(time.monotonic() - t0, 1)
        finally:
            with batch_lock:
                batch_state["running"] = False
                batch_state["current"] = ""
                batch_state["elapsed_seconds"] = round(time.monotonic() - t0, 1)

    def _compute_summary(findings: list[Any]) -> dict[str, Any]:
        by_status: dict[str, int] = {}
        by_rec: dict[str, int] = {}
        by_disp: dict[str, int] = {}
        by_sev: dict[str, int] = {}
        by_cwe: dict[str, int] = {}
        cwes: set[str] = set()
        for f in findings:
            by_status[f.status.value] = by_status.get(f.status.value, 0) + 1
            if f.ai_recommendation:
                by_rec[f.ai_recommendation.value] = by_rec.get(f.ai_recommendation.value, 0) + 1
            if f.final_disposition:
                by_disp[f.final_disposition] = by_disp.get(f.final_disposition, 0) + 1
            by_sev[f.scanner_severity] = by_sev.get(f.scanner_severity, 0) + 1
            by_cwe[f.primary_cwe] = by_cwe.get(f.primary_cwe, 0) + 1
            cwes.add(f.primary_cwe)
        sorted_cwes = sorted(cwes, key=lambda x: int(x) if x.isdigit() else 9999)
        return {
            "total": len(findings),
            "by_status": by_status,
            "by_recommendation": by_rec,
            "by_disposition": by_disp,
            "by_severity": by_sev,
            "by_cwe": {c: by_cwe[c] for c in sorted_cwes},
            "cwes": sorted_cwes,
        }

    # ---------------- Health ----------------
    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # ---------------- Web Pages ----------------
    @app.get("/", response_class=HTMLResponse)
    def page_dashboard(
        request: Request,
        status: Optional[str] = Query(default=None),
        cwe: Optional[str] = Query(default=None),
        severity: Optional[str] = Query(default=None),
        recommendation: Optional[str] = Query(default=None),
    ) -> HTMLResponse:
        all_findings = db.list_findings()
        filtered = _sort_findings_default(
            db.list_findings(
                status=status or None,
                cwe=cwe or None,
                severity=severity or None,
                recommendation=recommendation or None,
            )
        )
        reviewers = db.get_latest_reviewers_map()
        scores_map = db.get_latest_scores_map()
        return templates.TemplateResponse(
            request=request,
            name="dashboard.html",
            context={
                "active_nav": "dashboard",
                "findings": filtered,
                "summary": _compute_summary(all_findings),
                "reviewers": reviewers,
                "scores_map": scores_map,
                "filters": {
                    "status": status or "",
                    "cwe": cwe or "",
                    "severity": severity or "",
                    "recommendation": recommendation or "",
                },
            },
        )

    @app.get("/upload", response_class=HTMLResponse)
    def page_upload(request: Request) -> HTMLResponse:
        src_root = cfg.data_dir / "03_source_code"
        snapshots = sorted(p.name for p in src_root.iterdir() if p.is_dir()) if src_root.exists() else []
        var_root = cfg.variants_dir / "03_source_code"
        var_snaps = sorted(p.name for p in var_root.iterdir() if p.is_dir()) if var_root.exists() else []
        return templates.TemplateResponse(
            request=request,
            name="upload.html",
            context={
                "active_nav": "upload",
                "contexts": enricher.all_contexts(),
                "snapshots": snapshots,
                "variant_snapshots": var_snaps,
                "findings": db.list_findings(),
            },
        )

    @app.get("/findings/{finding_id}", response_class=HTMLResponse)
    def page_walkthrough(request: Request, finding_id: str) -> HTMLResponse:
        finding = db.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")

        app_ctx = enricher.enrich(finding)
        rule = scanner_rules.get(finding.scanner_rule_id)
        latest = db.get_latest_result(finding_id)
        result = latest[1] if latest else None
        decision = db.get_latest_decision(finding_id)
        audit_events = audit.timeline(finding_id=finding_id)

        flagged_lines: list[str] = []
        try:
            snap_dir = snapshot_loader.resolve_folder(finding.source_code_folder)
            flagged_lines = snapshot_loader.read_file_safe(snap_dir, finding.file_name).splitlines()
        except Exception:
            flagged_lines = []

        ordered = _sort_findings_default(db.list_findings())
        ordered_ids = [f.finding_id for f in ordered]
        prev_id: Optional[str] = None
        next_id: Optional[str] = None
        if finding_id in ordered_ids:
            idx = ordered_ids.index(finding_id)
            if idx > 0:
                prev_id = ordered_ids[idx - 1]
            if idx + 1 < len(ordered_ids):
                next_id = ordered_ids[idx + 1]

        vm = build_walkthrough_view_model(
            finding=finding,
            app_ctx=app_ctx,
            rule=rule,
            result=result,
            decision=decision,
            audit_events=audit_events,
            snapshot_loader=snapshot_loader,
            engine_cfg=engine_cfg,
        )

        return templates.TemplateResponse(
            request=request,
            name="walkthrough.html",
            context={
                "active_nav": "dashboard",
                "finding": finding,
                "app_ctx": app_ctx,
                "rule": rule,
                "result": result,
                "decision": decision,
                "audit_events": audit_events,
                "flagged_lines": flagged_lines,
                "vm": vm,
                "prev_finding_id": prev_id,
                "next_finding_id": next_id,
            },
        )

    # ---------------- REST API ----------------
    @app.post("/api/datasets/load-default", response_model=IngestReport)
    def api_load_default() -> IngestReport:
        findings, report = load_default_dataset(cfg.data_dir)
        for f in findings:
            db.upsert_finding(f)
        audit.record(
            actor="system",
            event_type="ingested",
            details={"source": "load-default", "loaded": report.loaded, "rejected": report.rejected},
            config_hash=engine_cfg.config_hash,
        )
        return report

    @app.post("/api/datasets/load-variants", response_model=IngestReport)
    def api_load_variants() -> IngestReport:
        if not (cfg.variants_dir / "02_current_vulnerabilities").exists():
            raise HTTPException(status_code=404, detail="Variants directory not found")
        findings, report = load_default_dataset(cfg.variants_dir)
        for f in findings:
            db.upsert_finding(f)
        audit.record(
            actor="system",
            event_type="ingested",
            details={"source": "load-variants", "loaded": report.loaded, "rejected": report.rejected},
            config_hash=engine_cfg.config_hash,
        )
        return report

    @app.post("/api/datasets/load-mutations", response_model=IngestReport)
    def api_load_mutations() -> IngestReport:
        if not (mutations_dir / "02_current_vulnerabilities").exists():
            raise HTTPException(status_code=404, detail="Mutations directory not found")
        findings, report = load_default_dataset(mutations_dir)
        for f in findings:
            db.upsert_finding(f)
        audit.record(
            actor="system",
            event_type="ingested",
            details={"source": "load-mutations", "loaded": report.loaded, "rejected": report.rejected},
            config_hash=engine_cfg.config_hash,
        )
        return report

    @app.post("/api/datasets/upload", response_model=IngestReport)
    async def api_upload_dump(file: UploadFile = File(...)) -> IngestReport:
        raw = await file.read()
        fname = (file.filename or "").lower()
        try:
            if fname.endswith(".csv"):
                findings, report = load_csv_dump(raw)
            else:
                findings, report = load_json_dump(raw)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid dump file: {exc}") from exc

        for f in findings:
            db.upsert_finding(f)
        audit.record(
            actor="system",
            event_type="ingested",
            details={"source": fname or "upload", "loaded": report.loaded, "rejected": report.rejected, "deduplicated": report.deduplicated},
            config_hash=engine_cfg.config_hash,
        )
        return report

    @app.get("/api/datasets/export-sample-dump")
    def api_export_sample_dump() -> JSONResponse:
        findings, _ = load_default_dataset(cfg.data_dir)
        return JSONResponse(content=export_findings_as_dump(findings))

    @app.get("/api/findings")
    def api_list_findings(
        status: Optional[str] = None,
        cwe: Optional[str] = None,
        severity: Optional[str] = None,
        recommendation: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        items = _sort_findings_default(
            db.list_findings(status=status, cwe=cwe, severity=severity, recommendation=recommendation)
        )
        scores_map = db.get_latest_scores_map()
        reviewers_map = db.get_latest_reviewers_map()
        out: list[dict[str, Any]] = []
        for f in items:
            d = f.model_dump(mode="json")
            sc = scores_map.get(f.finding_id)
            d["fp_score"] = sc["fp_score"] if sc else None
            d["ref_score"] = sc["ref_score"] if sc else None
            d["ai_confidence"] = sc["confidence"] if sc else None
            d["reviewer"] = reviewers_map.get(f.finding_id)
            out.append(d)
        return out

    @app.get("/api/findings/{finding_id}")
    def api_get_finding(finding_id: str) -> dict[str, Any]:
        finding = db.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        app_ctx = enricher.enrich(finding)
        latest = db.get_latest_result(finding_id)
        result = latest[1] if latest else None
        decision = db.get_latest_decision(finding_id)
        audit_events = audit.timeline(finding_id=finding_id)
        vm = build_walkthrough_view_model(
            finding=finding,
            app_ctx=app_ctx,
            rule=scanner_rules.get(finding.scanner_rule_id),
            result=result,
            decision=decision,
            audit_events=audit_events,
            snapshot_loader=snapshot_loader,
            engine_cfg=engine_cfg,
        )
        return {
            "finding": finding.model_dump(mode="json"),
            "application_context": app_ctx.model_dump(mode="json"),
            "latest_result": result.model_dump(mode="json") if result else None,
            "decision": decision.model_dump(mode="json") if decision else None,
            "view_model": {
                "headline": vm["headline"],
                "recommendation_subtitle": vm["recommendation_subtitle"],
                "deciding_evidence_ids": vm["deciding_evidence_ids"],
                "path_views": vm["path_views"],
                "conditional_branches": vm["conditional_branches"],
                "plain_summary": vm["plain_summary"],
                "missing_items_actionable": vm["missing_items_actionable"],
            },
        }

    @app.post("/api/findings/{finding_id}/analyze")
    def api_analyze_one(finding_id: str) -> dict[str, Any]:
        return _run_one(finding_id)

    @app.post("/api/findings/analyze-all")
    def api_analyze_all(background_tasks: BackgroundTasks) -> dict[str, Any]:
        with batch_lock:
            if batch_state["running"]:
                return {"started": False, "message": "Batch analysis already in progress"}
        all_findings = db.list_findings()
        ids = [
            f.finding_id
            for f in all_findings
            if f.status != InvestigationStatus.REVIEWED and db.get_latest_decision(f.finding_id) is None
        ]
        skipped = len(all_findings) - len(ids)
        background_tasks.add_task(_run_batch, ids)
        return {"started": True, "total": len(ids), "skipped_reviewed": skipped}

    @app.get("/api/progress")
    def api_progress() -> dict[str, Any]:
        with batch_lock:
            return dict(batch_state)

    @app.get("/api/findings/{finding_id}/code/{file_path:path}")
    def api_get_code(
        finding_id: str,
        file_path: str,
        from_line: Optional[int] = Query(default=None, alias="from"),
        to_line: Optional[int] = Query(default=None, alias="to"),
    ) -> dict[str, Any]:
        finding = db.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        try:
            snap_dir = snapshot_loader.resolve_folder(finding.source_code_folder)
            content = snapshot_loader.read_file_safe(snap_dir, file_path)
        except ValueError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

        lines = content.splitlines()
        if from_line is not None and to_line is not None:
            s = max(1, from_line)
            e = min(len(lines), to_line)
            lines = lines[s - 1 : e]
        return {"file": file_path, "lines": lines, "total_lines": len(content.splitlines())}

    @app.post("/api/findings/{finding_id}/review")
    def api_submit_review(finding_id: str, body: ReviewDecisionRequest) -> dict[str, Any]:
        try:
            decision = review_service.submit_decision(finding_id, body)
            return decision.model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/findings/{finding_id}/report.json")
    def api_report_json(finding_id: str) -> JSONResponse:
        finding = db.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        latest = db.get_latest_result(finding_id)
        result = latest[1] if latest else None
        decision = db.get_latest_decision(finding_id)
        events = audit.timeline(finding_id=finding_id)
        audit.record("system", "report_exported", finding_id, {"format": "json"}, config_hash=engine_cfg.config_hash)
        payload = render_report_json(finding, enricher.enrich(finding), scanner_rules.get(finding.scanner_rule_id), result, decision, events)
        return JSONResponse(content=payload)

    @app.get("/api/findings/{finding_id}/report.md", response_class=PlainTextResponse)
    def api_report_md(finding_id: str) -> PlainTextResponse:
        finding = db.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        latest = db.get_latest_result(finding_id)
        result = latest[1] if latest else None
        decision = db.get_latest_decision(finding_id)
        events = audit.timeline(finding_id=finding_id)
        audit.record("system", "report_exported", finding_id, {"format": "md"}, config_hash=engine_cfg.config_hash)
        md = render_report_markdown(finding, enricher.enrich(finding), scanner_rules.get(finding.scanner_rule_id), result, decision, events)
        return PlainTextResponse(content=md, media_type="text/markdown")

    @app.get("/api/findings/{finding_id}/report.html", response_class=HTMLResponse)
    def api_report_html(request: Request, finding_id: str) -> HTMLResponse:
        finding = db.get_finding(finding_id)
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        app_ctx = enricher.enrich(finding)
        rule = scanner_rules.get(finding.scanner_rule_id)
        latest = db.get_latest_result(finding_id)
        result = latest[1] if latest else None
        decision = db.get_latest_decision(finding_id)
        events = audit.timeline(finding_id=finding_id)
        audit.record("system", "report_exported", finding_id, {"format": "html"}, config_hash=engine_cfg.config_hash)
        vm = build_walkthrough_view_model(
            finding=finding,
            app_ctx=app_ctx,
            rule=rule,
            result=result,
            decision=decision,
            audit_events=events,
            snapshot_loader=snapshot_loader,
            engine_cfg=engine_cfg,
        )
        return templates.TemplateResponse(
            request=request,
            name="report_print.html",
            context={
                "finding": finding,
                "app_ctx": app_ctx,
                "result": result,
                "decision": decision,
                "audit_events": events,
                "vm": vm,
            },
        )

    @app.get("/api/demo-sequence")
    def api_demo_sequence() -> dict[str, Any]:
        """Select highest-confidence analyzed finding from each category (FP, VALID, NEEDS_MORE_EVIDENCE) dynamically."""
        findings = db.list_findings()
        scores_map = db.get_latest_scores_map()
        picks: list[dict[str, Any]] = []
        for rec_val, label in [
            ("LIKELY_FALSE_POSITIVE", "Likely FP"),
            ("LIKELY_VALID_DEFECT", "Likely valid"),
            ("NEEDS_MORE_EVIDENCE", "Needs manual review"),
        ]:
            candidates = [f for f in findings if f.ai_recommendation and f.ai_recommendation.value == rec_val]
            if not candidates:
                continue
            best = max(
                candidates,
                key=lambda f: (
                    float(scores_map.get(f.finding_id, {}).get("confidence", 0.0)),
                    f.finding_id,
                ),
            )
            picks.append(
                {
                    "finding_id": best.finding_id,
                    "recommendation": rec_val,
                    "label": label,
                    "confidence": float(scores_map.get(best.finding_id, {}).get("confidence", 0.0)),
                    "cwe": f"CWE-{best.primary_cwe}",
                }
            )
        return {"sequence": picks}

    @app.get("/api/audit")
    def api_audit(finding_id: Optional[str] = None) -> list[dict[str, Any]]:
        return [e.model_dump(mode="json") for e in audit.timeline(finding_id=finding_id)]

    @app.get("/api/summary")
    def api_summary() -> dict[str, Any]:
        return _compute_summary(db.list_findings())

    @app.get("/api/config")
    def api_get_config() -> dict[str, Any]:
        return {
            "config_hash": engine_cfg.config_hash,
            "thresholds": engine_cfg.thresholds,
            "fp_confidence": engine_cfg.fp_confidence,
            "reference_score": engine_cfg.reference_score,
            "fp_rules_count": len(engine_cfg.fp_rules.get("rules", [])),
        }

    @app.put("/api/config")
    def api_update_thresholds(payload: dict[str, Any]) -> dict[str, Any]:
        nonlocal engine_cfg
        import hashlib
        from triagelens.config_loader import EngineConfig

        reviewer = str(payload.get("reviewer") or "").strip()
        if not reviewer:
            raise HTTPException(status_code=400, detail="Reviewer name is required to update configuration")

        th_in = payload.get("thresholds")
        if not isinstance(th_in, dict):
            raise HTTPException(status_code=400, detail="Payload must contain a 'thresholds' object")

        if (
            "guards" in payload
            or "guards" in th_in
            or any(k in th_in for k in ("any_contradiction_blocks_fp", "deciding_gap_forces_needs_more_evidence"))
        ):
            raise HTTPException(status_code=400, detail="Safety guards are read-only and cannot be modified via API")

        old_thresholds = dict(engine_cfg.thresholds.get("thresholds", {}))
        merged = {
            "version": engine_cfg.thresholds.get("version", "1.0"),
            "thresholds": dict(old_thresholds),
            "guards": dict(engine_cfg.thresholds.get("guards", {})),
        }
        inner_th = th_in.get("thresholds", th_in)
        if not isinstance(inner_th, dict):
            raise HTTPException(status_code=400, detail="Invalid 'thresholds' structure")
        for key in ("fp_min_confidence", "fp_min_reference", "valid_max_confidence"):
            if key in inner_th:
                try:
                    val = int(inner_th[key])
                except (TypeError, ValueError) as exc:
                    raise HTTPException(status_code=400, detail=f"Invalid integer for {key}") from exc
                if not 0 <= val <= 100:
                    raise HTTPException(status_code=400, detail=f"{key} must be between 0 and 100")
                merged["thresholds"][key] = val

        new_hash = "sha256:" + hashlib.sha256(
            json.dumps(
                {
                    "fp_rules": engine_cfg.fp_rules,
                    "fp_confidence": engine_cfg.fp_confidence,
                    "reference_score": engine_cfg.reference_score,
                    "thresholds": merged,
                },
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()[:16]

        engine_cfg = EngineConfig(
            fp_rules=engine_cfg.fp_rules,
            fp_confidence=engine_cfg.fp_confidence,
            reference_score=engine_cfg.reference_score,
            thresholds=merged,
            config_hash=new_hash,
        )
        audit.record(
            actor=reviewer,
            event_type="config_changed",
            details={"old_thresholds": old_thresholds, "new_thresholds": merged["thresholds"]},
            config_hash=new_hash,
        )
        return {"config_hash": engine_cfg.config_hash, "thresholds": engine_cfg.thresholds}

    return app


app = create_app()
