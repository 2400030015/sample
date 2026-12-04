def test_review_workflow_no_auto_close_and_override_requires_comment(client):
    # Before analysis, final_disposition is None
    f_before = client.get("/api/findings/CASE-001").json()["finding"]
    assert f_before["final_disposition"] is None

    # Analyze CASE-001: AI moves to HUMAN_REVIEW_PENDING, never REVIEWED
    r_ana = client.post("/api/findings/CASE-001/analyze")
    assert r_ana.status_code == 200
    f_after = client.get("/api/findings/CASE-001").json()["finding"]
    assert f_after["status"] == "HUMAN_REVIEW_PENDING"
    assert f_after["final_disposition"] is None

    # Override without comment must be rejected (400)
    r_bad = client.post(
        "/api/findings/CASE-001/review",
        json={"reviewer": "Amrutha", "action": "OVERRIDE", "final_disposition": "LIKELY_VALID_DEFECT", "comment": ""},
    )
    assert r_bad.status_code == 400

    # Override with comment succeeds and logs audit trail
    r_ok = client.post(
        "/api/findings/CASE-001/review",
        json={
            "reviewer": "Amrutha",
            "action": "OVERRIDE",
            "final_disposition": "LIKELY_VALID_DEFECT",
            "comment": "Escalating per team review policy.",
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["final_disposition"] == "LIKELY_VALID_DEFECT"

    f_rev = client.get("/api/findings/CASE-001").json()["finding"]
    assert f_rev["status"] == "REVIEWED"
    assert f_rev["final_disposition"] == "LIKELY_VALID_DEFECT"

    audit = client.get("/api/audit?finding_id=CASE-001").json()
    event_types = [e["event_type"] for e in audit]
    assert "analysis_completed" in event_types
    assert "decision_overridden" in event_types


def test_code_endpoint_blocks_path_traversal(client):
    resp = client.get("/api/findings/CASE-001/code/../../etc/passwd")
    assert resp.status_code in (403, 404)


def test_accept_escalate_code_slice_and_config_update(client, test_settings):
    # Analyze CASE-003 and ACCEPT
    r3 = client.post("/api/findings/CASE-003/analyze")
    assert r3.status_code == 200
    acc = client.post(
        "/api/findings/CASE-003/review",
        json={"reviewer": "Rudraksh", "action": "ACCEPT", "comment": "Verified normalize+startsWith"},
    )
    assert acc.status_code == 200
    assert acc.json()["final_disposition"] == "LIKELY_FALSE_POSITIVE"

    # Analyze CASE-016 and ESCALATE
    r16 = client.post("/api/findings/CASE-016/analyze")
    assert r16.status_code == 200
    esc = client.post(
        "/api/findings/CASE-016/review",
        json={"reviewer": "Diya", "action": "ESCALATE", "comment": "Need ops yaml"},
    )
    assert esc.status_code == 200
    assert esc.json()["final_disposition"] == "NEEDS_FURTHER_REVIEW"

    # Code slice query parameters work safely
    slice_resp = client.get("/api/findings/CASE-003/code/StoragePathResolver.java?from=23&to=30")
    assert slice_resp.status_code == 200
    assert len(slice_resp.json()["lines"]) == 8

    # PUT /api/config validates input and updates in-memory config without mutating disk YAML
    orig_yaml = (test_settings.config_dir / "thresholds.yaml").read_text(encoding="utf-8")
    bad_cfg = client.put("/api/config", json={"thresholds": {"fp_min_confidence": 999}})
    assert bad_cfg.status_code == 400

    good_cfg = client.put("/api/config", json={"thresholds": {"fp_min_confidence": 80}})
    assert good_cfg.status_code == 200
    assert good_cfg.json()["thresholds"]["thresholds"]["fp_min_confidence"] == 80
    assert (test_settings.config_dir / "thresholds.yaml").read_text(encoding="utf-8") == orig_yaml


def test_llm_provider_none_offline_mode(tmp_path, code_root, dataset_dir):
    from dataclasses import replace
    from fastapi.testclient import TestClient
    from triagelens.main import create_app
    from triagelens.settings import Settings

    s = Settings(
        app_port=8080,
        data_dir=dataset_dir,
        variants_dir=code_root / "data" / "variants",
        inventory_path=code_root / "data" / "inventory" / "applications.json",
        config_dir=code_root / "config",
        db_path=tmp_path / "none_llm.db",
        llm_provider="none",
        llm_model="changeme",
        llm_base_url="changeme",
        llm_api_key="changeme",
    )
    c = TestClient(create_app(s))
    res = c.post("/api/findings/CASE-001/analyze").json()
    assert res["recommendation"] == "LIKELY_FALSE_POSITIVE"
    assert res["llm_narrative"] is None
