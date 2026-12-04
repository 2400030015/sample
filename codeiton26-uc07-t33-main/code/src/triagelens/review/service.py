"""Human-in-the-loop review service enforcing manual disposition rules."""

from __future__ import annotations

from triagelens.audit import AuditService
from triagelens.models import (
    Recommendation,
    ReviewAction,
    ReviewDecisionRecord,
    ReviewDecisionRequest,
)
from triagelens.storage import Database

VALID_OVERRIDE_DISPOSITIONS = {
    Recommendation.LIKELY_FALSE_POSITIVE.value,
    Recommendation.NEEDS_MORE_EVIDENCE.value,
    Recommendation.LIKELY_VALID_DEFECT.value,
}


class ReviewService:
    def __init__(self, db: Database, audit: AuditService) -> None:
        self.db = db
        self.audit = audit

    def submit_decision(self, finding_id: str, req: ReviewDecisionRequest) -> ReviewDecisionRecord:
        finding = self.db.get_finding(finding_id)
        if not finding:
            raise KeyError(f"Finding not found: {finding_id}")

        reviewer = req.reviewer.strip()
        if not reviewer:
            raise ValueError("Reviewer name is required to record a disposition.")

        latest = self.db.get_latest_result(finding_id)
        if not latest:
            raise ValueError("Finding must be analyzed before recording a human review decision.")
        run_id, result = latest

        comment = req.comment.strip()
        if req.action == ReviewAction.ACCEPT:
            final_disp = result.recommendation.value
            event_type = "decision_accepted"
        elif req.action == ReviewAction.OVERRIDE:
            if not req.final_disposition or req.final_disposition not in VALID_OVERRIDE_DISPOSITIONS:
                raise ValueError("Override requires selecting a valid final_disposition.")
            if not comment:
                raise ValueError("Override requires a mandatory reviewer comment.")
            final_disp = req.final_disposition
            event_type = "decision_overridden"
        elif req.action == ReviewAction.ESCALATE:
            final_disp = "NEEDS_FURTHER_REVIEW"
            event_type = "decision_escalated"
        else:
            raise ValueError(f"Unsupported review action: {req.action}")

        decision = self.db.save_review_decision(
            finding_id=finding_id,
            run_id=run_id,
            reviewer=reviewer,
            action=req.action,
            final_disposition=final_disp,
            comment=comment,
            edited_explanation=req.edited_explanation.strip() if req.edited_explanation else None,
        )
        self.audit.record(
            actor=reviewer,
            event_type=event_type,
            finding_id=finding_id,
            details={
                "action": req.action.value,
                "ai_recommendation": result.recommendation.value,
                "final_disposition": final_disp,
                "comment": comment,
            },
            config_hash=result.config_hash,
            result_hash=result.result_hash,
        )
        if req.edited_explanation and req.edited_explanation.strip():
            self.audit.record(
                actor=reviewer,
                event_type="recommendation_edited",
                finding_id=finding_id,
                details={"edited_explanation_length": len(req.edited_explanation.strip())},
                config_hash=result.config_hash,
                result_hash=result.result_hash,
            )
        return decision
