def test_view_model_headlines_paths_and_walkthrough_html(client):
    # Analyze one FP (CASE-001), one VALID (CASE-006), and one NEEDS_MORE_EVIDENCE (CASE-016)
    for fid in ("CASE-001", "CASE-006", "CASE-016"):
        assert client.post(f"/api/findings/{fid}/analyze").status_code == 200

    # 1. FP case: CASE-001
    d1 = client.get("/api/findings/CASE-001").json()
    vm1 = d1["view_model"]
    assert vm1["recommendation_subtitle"] == "Likely FP"
    assert "ReportAccessPolicy" in vm1["headline"]
    assert vm1["path_views"][0]["status"] == "Guarded"
    assert any(n["kind"] == "control" for n in vm1["path_views"][0]["nodes"])

    html1 = client.get("/findings/CASE-001").text
    assert 'option value="" selected>Select outcome' in html1
    assert 'option value="LIKELY_FALSE_POSITIVE"' not in html1.split('id="overrideSelect"')[1].split("</select>")[0]
    assert 'id="overrideSubmitBtn"' in html1 and "disabled" in html1.split('id="overrideSubmitBtn"')[1].split(">")[0]

    # 2. VALID case with two contrasting paths: CASE-006
    d6 = client.get("/api/findings/CASE-006").json()
    vm6 = d6["view_model"]
    assert vm6["recommendation_subtitle"] == "Likely valid"
    assert "exportPeriod" in vm6["headline"] and "summary()" in vm6["headline"]
    statuses6 = [pv["status"] for pv in vm6["path_views"]]
    assert "Unguarded" in statuses6
    assert "Guarded" in statuses6
    unguarded_nodes = next(pv["nodes"] for pv in vm6["path_views"] if pv["status"] == "Unguarded")
    assert any(n["kind"] == "missing" and "no authorization check" in n["label"] for n in unguarded_nodes)
    guarded_nodes = next(pv["nodes"] for pv in vm6["path_views"] if pv["status"] == "Guarded")
    assert any(n["kind"] == "control" and "PayrollAccessPolicy.requirePayrollAdmin" in n["label"] for n in guarded_nodes)

    html6 = client.get("/findings/CASE-006").text
    assert "deciding" in html6
    assert html6.index("CONTRADICTS_FP") < html6.index("SUPPORTS_FP")
    assert "print-summary-card" in client.get("/api/findings/CASE-006/report.html").text

    # 3. Conditional runtime toggle case: CASE-016
    d16 = client.get("/api/findings/CASE-016").json()
    vm16 = d16["view_model"]
    assert vm16["recommendation_subtitle"] == "Needs manual review"
    assert "provisioning.security.mode" in vm16["headline"]
    pv16 = vm16["path_views"][0]
    assert pv16["status"] == "Undetermined"
    assert pv16["fork"] is not None
    assert pv16["fork"]["property_name"] == "provisioning.security.mode"
    branch_vals = {b["condition_value"] for b in pv16["fork"]["branches"]}
    assert {"factory-floor", "mtls"}.issubset(branch_vals)
    cfg_gaps = [m for m in vm16["missing_items_actionable"] if m["category"] == "configuration"]
    assert cfg_gaps and "provisioning.security.mode" in cfg_gaps[0]["team_question"]

    html16 = client.get("/findings/CASE-016").text
    assert "Missing Code" not in html16
    assert "Copy</button>" in html16

    # 4. Dashboard enriched scores & Demo sequence
    rows = {f["finding_id"]: f for f in client.get("/api/findings").json()}
    assert rows["CASE-001"]["fp_score"] is not None
    assert rows["CASE-001"]["ref_score"] is not None
    assert rows["CASE-001"]["ai_confidence"] is not None

    seq = client.get("/api/demo-sequence").json()["sequence"]
    assert len(seq) == 3
    recs = [item["recommendation"] for item in seq]
    assert recs == ["LIKELY_FALSE_POSITIVE", "LIKELY_VALID_DEFECT", "NEEDS_MORE_EVIDENCE"]
