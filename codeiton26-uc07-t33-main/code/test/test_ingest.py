import json
from triagelens.ingest import load_csv_dump, load_default_dataset, load_json_dump


def test_load_default_dataset(dataset_dir):
    findings, report = load_default_dataset(dataset_dir)
    assert report.loaded == 20
    assert report.rejected == 0
    assert len(findings) == 20


def test_csv_ingest_supports_low_severity_and_rejects_bad_rows():
    csv_bytes = (
        "finding_id,repository_name,file_path,start_line,end_line,primary_cwe,scanner_severity,scanner_confidence,scanner_message\n"
        "CSV-001,app-a,Foo.java,10,12,89,LOW,low,Test low severity\n"
        "CSV-001,app-a,Foo.java,10,12,89,LOW,low,Duplicate should dedupe\n"
        ",app-b,Bar.java,5,6,79,HIGH,high,Missing ID should reject\n"
        "CSV-003,app-c,Baz.java,0,2,22,HIGH,high,Invalid line should reject\n"
    ).encode("utf-8")
    findings, report = load_csv_dump(csv_bytes)
    assert report.loaded == 1
    assert report.deduplicated == 1
    assert report.rejected == 2
    assert findings[0].scanner_severity == "LOW"
    assert findings[0].remediation is None


def test_json_dump_upload_via_api(client):
    payload = json.dumps({
        "findings": [
            {
                "finding_id": "JSON-999",
                "repository_name": "reporting-module",
                "file_name": "ReportRepository.java",
                "start_line": 35,
                "end_line": 40,
                "primary_cwe": "862",
                "scanner_severity": "LOW",
                "scanner_message": "Uploaded JSON test",
                "source_code_folder": "03_source_code/CASE-001",
            }
        ]
    }).encode("utf-8")
    resp = client.post("/api/datasets/upload", files={"file": ("dump.json", payload, "application/json")})
    assert resp.status_code == 200
    data = resp.json()
    assert data["loaded"] == 1
    assert "JSON-999" in data["finding_ids"]
