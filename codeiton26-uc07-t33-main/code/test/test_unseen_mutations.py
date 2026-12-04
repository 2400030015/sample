from pathlib import Path
from triagelens.config_loader import load_engine_config
from triagelens.context import ContextEnricher
from triagelens.ingest import load_default_dataset, load_historical_cases, load_scanner_rules
from triagelens.pipeline import run_investigation
from triagelens.snapshot import SnapshotLoader

EXPECTED_MUTATIONS = {
    "MUT-005-author-raw": "LIKELY_VALID_DEFECT",
    "MUT-003-no-containment": "LIKELY_VALID_DEFECT",
    "MUT-019-raw-sort": "LIKELY_VALID_DEFECT",
    "MUT-017-no-mask": "LIKELY_VALID_DEFECT",
    "MUT-014-wrong-pattern": "LIKELY_VALID_DEFECT",
    "MUT-008-suffix-host": "LIKELY_VALID_DEFECT",
    "MUT-011-no-verify": "LIKELY_VALID_DEFECT",
    "MUT-007-concat-like": "LIKELY_VALID_DEFECT",
}


def test_unseen_mutations_all_detected_as_valid_defects(test_settings, code_root: Path):
    mutations_dir = code_root / "data" / "mutations"
    findings, report = load_default_dataset(mutations_dir)
    assert report.loaded == len(EXPECTED_MUTATIONS)

    cfg = load_engine_config(test_settings.config_dir)
    enricher = ContextEnricher(test_settings.inventory_path)
    rules = load_scanner_rules(test_settings.data_dir)
    hist = load_historical_cases(test_settings.data_dir)
    snap = SnapshotLoader([mutations_dir, test_settings.data_dir])

    failures = []
    for f in findings:
        res, _ = run_investigation(f, enricher.enrich(f), rules.get(f.scanner_rule_id), hist, snap, cfg, test_settings)
        assert all(ev.verified for ev in res.evidence), f"Unverified evidence in {f.finding_id}"
        if res.recommendation.value != EXPECTED_MUTATIONS[f.finding_id]:
            failures.append(f"{f.finding_id}: got {res.recommendation.value}, expected {EXPECTED_MUTATIONS[f.finding_id]}")
    assert not failures, "\n".join(failures)
