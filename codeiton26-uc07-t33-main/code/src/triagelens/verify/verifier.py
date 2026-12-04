"""Citation verifier: guarantees every cited file, method, line range, and construct exists."""

from __future__ import annotations

import re
from triagelens.index.parser import CodeIndex
from triagelens.models import EvidenceItem


def _extract_tokens(construct: str) -> list[str]:
    tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", construct)
    return tokens[:4]


def verify_evidence_item(item: EvidenceItem, index: CodeIndex) -> bool:
    fi = index.get_file(item.file)
    if fi is None:
        return False
    if not item.lines or len(item.lines) < 1:
        return False

    start = item.lines[0]
    end = item.lines[-1]
    total = len(fi.lines)
    if start < 1 or end < start or end > total:
        return False

    if item.method and item.method not in ("<class>", "<field>", "<config>"):
        method_found = False
        for cls in fi.classes:
            for m in cls.methods:
                if m.name == item.method and m.start_line <= end and m.end_line >= start:
                    method_found = True
                    break
        if not method_found:
            return False

    slice_text = "\n".join(fi.lines[start - 1 : end])
    tokens = _extract_tokens(item.construct)
    if tokens:
        # At least one meaningful identifier token from construct must appear in the cited lines
        if not any(tok in slice_text for tok in tokens):
            return False
    return True


def verify_evidence_items(items: list[EvidenceItem], index: CodeIndex) -> list[EvidenceItem]:
    verified: list[EvidenceItem] = []
    for item in items:
        is_ok = verify_evidence_item(item, index)
        item.verified = is_ok
        verified.append(item)
    return verified


def verify_llm_claims(
    candidate_claims: list[dict],
    index: CodeIndex,
) -> tuple[list[dict], list[dict]]:
    """Validate optional LLM candidate citations against the parsed CodeIndex."""
    accepted: list[dict] = []
    rejected: list[dict] = []
    for claim in candidate_claims:
        file_name = str(claim.get("file", ""))
        method_name = claim.get("method")
        lines = claim.get("lines") or []
        construct = str(claim.get("construct", ""))
        fi = index.get_file(file_name)
        if fi is None or not isinstance(lines, list) or len(lines) < 1:
            rejected.append(claim)
            continue
        try:
            start = int(lines[0])
            end = int(lines[-1])
        except (TypeError, ValueError):
            rejected.append(claim)
            continue
        if start < 1 or end < start or end > len(fi.lines):
            rejected.append(claim)
            continue
        if method_name:
            if not any(
                m.name == method_name and m.start_line <= end and m.end_line >= start
                for c in fi.classes
                for m in c.methods
            ):
                rejected.append(claim)
                continue
        slice_text = "\n".join(fi.lines[start - 1 : end])
        tokens = _extract_tokens(construct)
        if tokens and not any(tok in slice_text for tok in tokens):
            rejected.append(claim)
            continue
        accepted.append(claim)
    return accepted, rejected
