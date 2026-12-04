ORACLE_20 = {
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


def test_end_to_end_all_20_cases_offline_with_mock_llm(client):
    findings = client.get("/api/findings").json()
    assert len(findings) == 20

    for f in findings:
        fid = f["finding_id"]
        resp = client.post(f"/api/findings/{fid}/analyze")
        assert resp.status_code == 200, f"Failed analyzing {fid}: {resp.text}"
        res = resp.json()

        # Check baseline oracle match & 0 valid defects labelled FP
        assert res["recommendation"] == ORACLE_20[fid]
        if ORACLE_20[fid] == "LIKELY_VALID_DEFECT":
            assert res["recommendation"] != "LIKELY_FALSE_POSITIVE"

        # Verify all evidence citations
        assert len(res["evidence"]) >= 1
        assert all(ev["verified"] for ev in res["evidence"]), f"Unverified evidence in {fid}"

        # Verify score breakdowns sum cleanly
        fp_sum = sum(row["contribution"] for row in res["fp_confidence"]["breakdown"])
        assert fp_sum == res["fp_confidence"]["score"]
        ref_sum = sum(row["contribution"] for row in res["reference_score"]["breakdown"])
        assert ref_sum == res["reference_score"]["score"]

        # Verify mock LLM narrative ran without hitting network
        assert res["llm_narrative"] and "[Mock LLM Narrative]" in res["llm_narrative"]

        # Verify determinism: second run produces identical result_hash
        res2 = client.post(f"/api/findings/{fid}/analyze").json()
        assert res2["result_hash"] == res["result_hash"]

        # Verify status is HUMAN_REVIEW_PENDING (never auto-REVIEWED)
        detail = client.get(f"/api/findings/{fid}").json()
        assert detail["finding"]["status"] == "HUMAN_REVIEW_PENDING"
        assert detail["finding"]["final_disposition"] is None

    # Verify walkthrough & report export endpoints on representative cases
    for sample_id in ("CASE-001", "CASE-006", "CASE-016"):
        assert client.get(f"/findings/{sample_id}").status_code == 200
        assert client.get(f"/api/findings/{sample_id}/report.html").status_code == 200
        assert client.get(f"/api/findings/{sample_id}/report.md").status_code == 200
        assert client.get(f"/api/findings/{sample_id}/report.json").status_code == 200
