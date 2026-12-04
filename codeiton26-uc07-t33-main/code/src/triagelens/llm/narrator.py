"""Optional LLM narrator with secret redaction, deterministic caching, and citation verification."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Optional

import httpx

from triagelens.detectors.base import DetectionOutcome
from triagelens.index.parser import CodeIndex
from triagelens.models import EvidenceItem, Finding, HistoricalComparison, Recommendation
from triagelens.settings import Settings
from triagelens.verify import verify_llm_claims

_SECRET_LITERAL_RE = re.compile(
    r'((?:PASSWORD|SECRET|API_KEY|TOKEN|PASSWD|CREDENTIALS)\s*=\s*)"[^"]*"',
    re.IGNORECASE,
)

_NARRATIVE_CACHE: dict[str, str] = {}


def redact_secrets(text: str) -> str:
    """Redact literal credential assignments before sending text to an external LLM."""
    return _SECRET_LITERAL_RE.sub(r'\1"<REDACTED>"', text)


def build_deterministic_explanation(
    finding: Finding,
    recommendation: Recommendation,
    reason: str,
    outcome: DetectionOutcome,
    history: list[HistoricalComparison],
    paths: list[list[str]],
) -> str:
    parts: list[str] = [
        f"Finding {finding.finding_id} (CWE-{finding.primary_cwe}: {finding.cwe_name}) in {finding.file_name}:{finding.start_line}-{finding.end_line} is classified as {recommendation.value}. {reason}"
    ]
    if paths:
        parts.append(f"Traced {len(paths)} execution path(s) from entry points (e.g. {' -> '.join(paths[0])}).")
    for rr in outcome.rule_results:
        if rr.summary:
            parts.append(f"[{rr.rule_id}] {rr.summary}")
    if history:
        rel_summary = "; ".join(f"{h.case_id}: {h.relation}" for h in history)
        parts.append(f"Historical context comparison: {rel_summary}.")
    return " ".join(parts)


@dataclass
class NarrativeOutput:
    narrative: Optional[str]
    rejected_claims: list[dict]
    provider_used: str


def generate_narrative(
    finding: Finding,
    recommendation: Recommendation,
    verified_evidence: list[EvidenceItem],
    paths: list[list[str]],
    index: CodeIndex,
    settings: Settings,
) -> NarrativeOutput:
    provider = settings.llm_provider
    if provider in ("", "none"):
        return NarrativeOutput(narrative=None, rejected_claims=[], provider_used="none")

    evidence_summary = [
        {
            "id": ev.id,
            "file": ev.file,
            "method": ev.method,
            "lines": ev.lines,
            "role": ev.role.value,
            "construct": redact_secrets(ev.construct),
            "stance": ev.stance.value,
        }
        for ev in verified_evidence
        if ev.verified
    ]

    prompt_payload = {
        "finding_id": finding.finding_id,
        "cwe": finding.primary_cwe,
        "recommendation": recommendation.value,
        "paths": paths,
        "verified_evidence": evidence_summary,
    }
    prompt_str = json.dumps(prompt_payload, sort_keys=True)
    cache_key = hashlib.sha256(f"{provider}:{settings.llm_model}:{prompt_str}".encode("utf-8")).hexdigest()
    if cache_key in _NARRATIVE_CACHE:
        return NarrativeOutput(narrative=_NARRATIVE_CACHE[cache_key], rejected_claims=[], provider_used=provider)

    if provider == "mock":
        cited = ", ".join(f"{e['file']}:{e['lines'][0]}" for e in evidence_summary[:3])
        text = (
            f"[Mock LLM Narrative] Based on verified evidence ({cited}), "
            f"the deterministic engine recommends {recommendation.value} for {finding.finding_id} (CWE-{finding.primary_cwe})."
        )
        _NARRATIVE_CACHE[cache_key] = text
        return NarrativeOutput(narrative=text, rejected_claims=[], provider_used="mock")

    # Optional external provider (openai-compatible / ollama) with temperature=0
    if settings.llm_base_url in ("", "changeme") or settings.llm_api_key in ("", "changeme"):
        return NarrativeOutput(narrative=None, rejected_claims=[], provider_used="none")

    system_msg = (
        "You are a security triage assistant. Summarize the investigation strictly from the provided verified_evidence JSON. "
        "Respond with JSON: {\"narrative\": \"...\", \"candidate_claims\": [{\"file\":..., \"method\":..., \"lines\":[s,e], \"construct\":...}]}"
    )
    try:
        headers = {"Authorization": f"Bearer {settings.llm_api_key}", "Content-Type": "application/json"}
        body = {
            "model": settings.llm_model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": system_msg},
                {"role": "user", "content": prompt_str},
            ],
        }
        url = settings.llm_base_url.rstrip("/") + "/chat/completions"
        with httpx.Client(timeout=15.0) as client:
            resp = client.post(url, headers=headers, json=body)
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
        parsed = json.loads(content)
        narrative = str(parsed.get("narrative", "")).strip() or None
        claims = parsed.get("candidate_claims") or []
        _, rejected = verify_llm_claims(claims, index)
        if rejected:
            # Do not trust narrative if hallucinated claims were returned
            return NarrativeOutput(narrative=None, rejected_claims=rejected, provider_used=provider)
        if narrative:
            _NARRATIVE_CACHE[cache_key] = narrative
        return NarrativeOutput(narrative=narrative, rejected_claims=[], provider_used=provider)
    except Exception:
        return NarrativeOutput(narrative=None, rejected_claims=[], provider_used=provider)
