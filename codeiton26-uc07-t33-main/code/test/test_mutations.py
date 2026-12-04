from triagelens.config_loader import load_engine_config
from triagelens.context import ContextEnricher
from triagelens.ingest import load_default_dataset, load_historical_cases, load_scanner_rules
from triagelens.pipeline import run_investigation
from triagelens.snapshot import SnapshotLoader

EXPECTED_VARIANTS = {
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


def test_all_mutation_variants_flip_as_expected(test_settings):
    variants_dir = test_settings.variants_dir
    findings, report = load_default_dataset(variants_dir)
    assert report.loaded == len(EXPECTED_VARIANTS)

    cfg = load_engine_config(test_settings.config_dir)
    enricher = ContextEnricher(test_settings.inventory_path)
    rules = load_scanner_rules(test_settings.data_dir)
    hist = load_historical_cases(test_settings.data_dir)
    snap = SnapshotLoader([variants_dir, test_settings.data_dir])

    for f in findings:
        res, _ = run_investigation(f, enricher.enrich(f), rules.get(f.scanner_rule_id), hist, snap, cfg, test_settings)
        assert res.recommendation.value == EXPECTED_VARIANTS[f.finding_id], (
            f"{f.finding_id}: got {res.recommendation.value}, expected {EXPECTED_VARIANTS[f.finding_id]}"
        )
        assert all(ev.verified for ev in res.evidence), f"Unverified evidence in {f.finding_id}"
