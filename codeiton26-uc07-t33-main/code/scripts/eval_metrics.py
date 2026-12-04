"""Reproducible offline evaluation script for TriageLens (official 20, 12 variants, 8 unseen mutations)."""

from __future__ import annotations

import os
import sys
import tempfile
import time
import zipfile
from pathlib import Path

CODE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CODE_ROOT / "src"))

from triagelens.config_loader import load_engine_config
from triagelens.context import ContextEnricher
from triagelens.ingest import load_default_dataset, load_historical_cases, load_scanner_rules
from triagelens.pipeline import run_investigation
from triagelens.settings import Settings
from triagelens.snapshot import SnapshotLoader

CLASSES = [
    "LIKELY_FALSE_POSITIVE",
    "NEEDS_MORE_EVIDENCE",
    "LIKELY_VALID_DEFECT",
]
SHORT = {
    "LIKELY_FALSE_POSITIVE": "FP",
    "NEEDS_MORE_EVIDENCE": "NME",
    "LIKELY_VALID_DEFECT": "VALID",
}

OFFICIAL_LABELS = {
    "CASE-001": "LIKELY_FALSE_POSITIVE",
    "CASE-002": "LIKELY_VALID_DEFECT",
    "CASE-003": "LIKELY_FALSE_POSITIVE",
    "CASE-004": "NEEDS_MORE_EVIDENCE",
    "CASE-005": "LIKELY_FALSE_POSITIVE",
    "CASE-006": "LIKELY_VALID_DEFECT",
    "CASE-007": "LIKELY_FALSE_POSITIVE",
    "CASE-008": "LIKELY_FALSE_POSITIVE",
    "CASE-009": "LIKELY_VALID_DEFECT",
    "CASE-010": "NEEDS_MORE_EVIDENCE",
    "CASE-011": "LIKELY_FALSE_POSITIVE",
    "CASE-012": "LIKELY_VALID_DEFECT",
    "CASE-013": "LIKELY_FALSE_POSITIVE",
    "CASE-014": "LIKELY_FALSE_POSITIVE",
    "CASE-015": "LIKELY_VALID_DEFECT",
    "CASE-016": "NEEDS_MORE_EVIDENCE",
    "CASE-017": "LIKELY_FALSE_POSITIVE",
    "CASE-018": "LIKELY_VALID_DEFECT",
    "CASE-019": "LIKELY_FALSE_POSITIVE",
    "CASE-020": "NEEDS_MORE_EVIDENCE",
}

VARIANT_LABELS = {
    "VAR-001-no-policy": "LIKELY_VALID_DEFECT",
    "VAR-006-fixed": "LIKELY_FALSE_POSITIVE",
    "VAR-002-fixed": "LIKELY_FALSE_POSITIVE",
    "VAR-009-fixed": "LIKELY_FALSE_POSITIVE",
    "VAR-012-fixed": "LIKELY_FALSE_POSITIVE",
    "VAR-015-fixed": "LIKELY_FALSE_POSITIVE",
    "VAR-016-mtls-only": "LIKELY_FALSE_POSITIVE",
    "VAR-004-impl-safe": "LIKELY_FALSE_POSITIVE",
    "VAR-004-impl-vuln": "LIKELY_VALID_DEFECT",
    "VAR-018-externalized": "LIKELY_FALSE_POSITIVE",
    "VAR-DEAD-01": "LIKELY_FALSE_POSITIVE",
    "VAR-TEST-01": "LIKELY_FALSE_POSITIVE",
}

MUTATION_LABELS = {
    "MUT-005-author-raw": "LIKELY_VALID_DEFECT",
    "MUT-003-no-containment": "LIKELY_VALID_DEFECT",
    "MUT-019-raw-sort": "LIKELY_VALID_DEFECT",
    "MUT-017-no-mask": "LIKELY_VALID_DEFECT",
    "MUT-014-wrong-pattern": "LIKELY_VALID_DEFECT",
    "MUT-008-suffix-host": "LIKELY_VALID_DEFECT",
    "MUT-011-no-verify": "LIKELY_VALID_DEFECT",
    "MUT-007-concat-like": "LIKELY_VALID_DEFECT",
}


def _resolve_data_dir() -> tuple[Path, tempfile.TemporaryDirectory | None]:
    env_dir = os.getenv("DATA_DIR")
    if env_dir and Path(env_dir).exists():
        return Path(env_dir), None
    local_pkg = CODE_ROOT / "data" / "package" / "Campus_Grad_AI_Vulnerability_Investigator"
    if local_pkg.exists():
        return local_pkg, None
    zip_path = CODE_ROOT.parent / "docs" / "Data and FAQs" / "Campus_Grad_AI_Vulnerability_Investigator_upload.zip"
    tmp = tempfile.TemporaryDirectory()
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(tmp.name)
    return Path(tmp.name) / "Campus_Grad_AI_Vulnerability_Investigator", tmp


def _evaluate_dataset(
    title: str,
    dataset_root: Path,
    labels: dict[str, str],
    settings: Settings,
    cfg,
    enricher: ContextEnricher,
    rules: dict,
    hist: list,
    snap: SnapshotLoader,
) -> dict:
    findings, report = load_default_dataset(dataset_root)
    assert report.loaded == len(labels), f"{title}: expected {len(labels)}, loaded {report.loaded}"

    matrix: dict[str, dict[str, int]] = {a: {p: 0 for p in CLASSES} for a in CLASSES}
    fp_scores: dict[str, list[int]] = {}
    ref_scores: dict[str, list[int]] = {}
    total_ev = 0
    verified_ev = 0
    deterministic_ok = 0

    t0 = time.perf_counter()
    for f in findings:
        actual = labels[f.finding_id]
        res, _ = run_investigation(f, enricher.enrich(f), rules.get(f.scanner_rule_id), hist, snap, cfg, settings)
        res2, _ = run_investigation(f, enricher.enrich(f), rules.get(f.scanner_rule_id), hist, snap, cfg, settings)
        if res.result_hash == res2.result_hash:
            deterministic_ok += 1

        pred = res.recommendation.value
        matrix[actual][pred] += 1
        fp_scores.setdefault(actual, []).append(res.fp_confidence.score)
        ref_scores.setdefault(actual, []).append(res.reference_score.score)
        total_ev += len(res.evidence)
        verified_ev += sum(1 for e in res.evidence if e.verified)
    elapsed = time.perf_counter() - t0

    total = len(findings)
    correct = sum(matrix[c][c] for c in CLASSES)
    real_defect_as_fp = matrix["LIKELY_VALID_DEFECT"]["LIKELY_FALSE_POSITIVE"]

    print(f"\n=== {title} ({total} cases) ===")
    print(
        f"Accuracy: {correct}/{total} ({100.0 * correct / total:.1f}%) | "
        f"Real defect predicted FP: {real_defect_as_fp} | "
        f"Citations verified: {verified_ev}/{total_ev} | "
        f"Deterministic: {deterministic_ok}/{total} | "
        f"Time: {elapsed:.2f}s"
    )
    print("\n3x3 Confusion Matrix (rows=Actual, cols=Predicted):")
    hdr = "Actual \\ Pred"
    print(f"{hdr:<12} {'FP':>6} {'NME':>6} {'VALID':>6}")
    for a in CLASSES:
        print(f"{SHORT[a]:<12} {matrix[a]['LIKELY_FALSE_POSITIVE']:>6} {matrix[a]['NEEDS_MORE_EVIDENCE']:>6} {matrix[a]['LIKELY_VALID_DEFECT']:>6}")

    print("\nPer-class metrics:")
    f1s: list[float] = []
    for c in CLASSES:
        support = sum(matrix[c].values())
        tp = matrix[c][c]
        pred_total = sum(matrix[a][c] for a in CLASSES)
        prec = tp / pred_total if pred_total > 0 else 0.0
        rec = tp / support if support > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        if support > 0:
            f1s.append(f1)
        print(f"  {c:<22} support={support:<2} precision={prec:.2f} recall={rec:.2f} F1={f1:.2f}")
    macro_f1 = sum(f1s) / len(f1s) if f1s else 0.0
    print(f"  Macro-F1 (present classes): {macro_f1:.2f}")

    print("\nScore calibration by label:")
    for lbl in sorted(fp_scores):
        fps = fp_scores[lbl]
        refs = ref_scores[lbl]
        print(
            f"  {lbl:<22} FP=[{min(fps)}..{max(fps)}] avg={sum(fps)/len(fps):.1f} | "
            f"Ref=[{min(refs)}..{max(refs)}] avg={sum(refs)/len(refs):.1f}"
        )

    return {
        "total": total,
        "correct": correct,
        "real_defect_as_fp": real_defect_as_fp,
        "verified_ev": verified_ev,
        "total_ev": total_ev,
        "elapsed": elapsed,
        "macro_f1": macro_f1,
    }


def main() -> int:
    data_dir, tmp_ctx = _resolve_data_dir()
    try:
        variants_dir = CODE_ROOT / "data" / "variants"
        mutations_dir = CODE_ROOT / "data" / "mutations"
        settings = Settings(
            app_port=8080,
            data_dir=data_dir,
            variants_dir=variants_dir,
            inventory_path=CODE_ROOT / "data" / "inventory" / "applications.json",
            config_dir=CODE_ROOT / "config",
            db_path=Path(tempfile.gettempdir()) / "triagelens_eval.db",
            llm_provider="none",
            llm_model="none",
            llm_base_url="none",
            llm_api_key="none",
        )
        cfg = load_engine_config(settings.config_dir)
        enricher = ContextEnricher(settings.inventory_path)
        rules = load_scanner_rules(settings.data_dir)
        hist = load_historical_cases(settings.data_dir)
        snap = SnapshotLoader([settings.data_dir, variants_dir, mutations_dir])

        print(f"TriageLens Evaluation (LLM_PROVIDER=none, config_hash={cfg.config_hash})")
        r1 = _evaluate_dataset("Official 20 Cases (Manual Baseline)", data_dir, OFFICIAL_LABELS, settings, cfg, enricher, rules, hist, snap)
        r2 = _evaluate_dataset("Team Regression Variants (12 Cases)", variants_dir, VARIANT_LABELS, settings, cfg, enricher, rules, hist, snap)
        r3 = _evaluate_dataset("Unseen Mutation Suite (8 Cases)", mutations_dir, MUTATION_LABELS, settings, cfg, enricher, rules, hist, snap)

        ok = (
            r1["correct"] == 20 and r1["real_defect_as_fp"] == 0
            and r2["correct"] == 12 and r2["real_defect_as_fp"] == 0
            and r3["correct"] == 8 and r3["real_defect_as_fp"] == 0
        )
        return 0 if ok else 1
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
