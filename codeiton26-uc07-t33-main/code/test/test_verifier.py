from pathlib import Path
from triagelens.index.parser import build_code_index
from triagelens.llm import redact_secrets
from triagelens.models import EvidenceItem, EvidenceRole
from triagelens.verify import verify_evidence_items, verify_llm_claims


def test_verifier_rejects_hallucinated_methods_and_lines(tmp_path: Path):
    jf = tmp_path / "Demo.java"
    jf.write_text(
        "package p;\npublic class Demo {\n    public void realMethod() {\n        int x = 1;\n    }\n}\n",
        encoding="utf-8",
    )
    idx = build_code_index(tmp_path, [jf])

    valid_ev = EvidenceItem(
        id="E1",
        file="Demo.java",
        method="realMethod",
        lines=[3, 5],
        role=EvidenceRole.CONTROL_PRESENT,
        construct="int x = 1;",
        relationship="real",
        why_it_matters="real",
    )
    bad_file = valid_ev.model_copy(update={"id": "E2", "file": "Missing.java"})
    bad_method = valid_ev.model_copy(update={"id": "E3", "method": "inventedMethod"})
    bad_lines = valid_ev.model_copy(update={"id": "E4", "lines": [1, 999]})
    bad_construct = valid_ev.model_copy(update={"id": "E5", "construct": "nonExistentCall()"})

    res = verify_evidence_items([valid_ev, bad_file, bad_method, bad_lines, bad_construct], idx)
    assert [r.verified for r in res] == [True, False, False, False, False]

    accepted, rejected = verify_llm_claims(
        [
            {"file": "Demo.java", "method": "realMethod", "lines": [3, 5], "construct": "int x = 1;"},
            {"file": "Demo.java", "method": "fakeMethod", "lines": [3, 5], "construct": "fake()"},
        ],
        idx,
    )
    assert len(accepted) == 1
    assert len(rejected) == 1


def test_secret_redaction_for_llm_prompts():
    raw = 'private static final String DB_PASSWORD = "Wh5ync!Synthetic-Only-2026";'
    redacted = redact_secrets(raw)
    assert "Wh5ync!Synthetic-Only-2026" not in redacted
    assert "<REDACTED>" in redacted
