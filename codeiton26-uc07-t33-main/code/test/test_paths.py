from pathlib import Path
from triagelens.index.parser import build_code_index
from triagelens.investigate import investigate_structure
from triagelens.models import Finding


def test_call_graph_path_tracing_and_distractor_isolation(tmp_path: Path):
    (tmp_path / "Ctrl.java").write_text(
        """package p;
import org.springframework.web.bind.annotation.*;
@RestController
public class Ctrl {
    private final Svc svc;
    public Ctrl(Svc svc) { this.svc = svc; }
    @GetMapping("/x")
    public String go() { return svc.run(); }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "Svc.java").write_text(
        """package p;
public class Svc {
    private final Repo repo;
    public Svc(Repo repo) { this.repo = repo; }
    public String run() { return repo.fetch(); }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "Repo.java").write_text(
        """package p;
import org.springframework.stereotype.Repository;
@Repository
public class Repo {
    public String fetch() { return "ok"; }
}
""",
        encoding="utf-8",
    )
    (tmp_path / "UnusedHelper.java").write_text("package p;\npublic class UnusedHelper {}\n", encoding="utf-8")

    files = sorted(tmp_path.glob("*.java"))
    idx = build_code_index(tmp_path, files)
    finding = Finding(
        finding_id="TEST-PATH",
        repository_name="repo",
        primary_cwe="862",
        cwe_name="Missing Authz",
        category_name="Authorization",
        scanner_rule_id="CWE-862-SYNTH",
        scanner_message="test",
        file_name="Repo.java",
        start_line=5,
        end_line=5,
        source_code_folder=".",
    )
    ctx = investigate_structure(finding, None, idx)
    assert ["Ctrl.go", "Svc.run", "Repo.fetch"] in ctx.execution_paths
    related_names = {r.file for r in ctx.related_files}
    assert "Ctrl.java" in related_names
    assert "Svc.java" in related_names
    assert "UnusedHelper.java" in ctx.distractor_files


def test_no_hardcoded_case_ids_in_source(code_root: Path):
    src_dir = code_root / "src" / "triagelens"
    for py_file in src_dir.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "CASE-0" not in text, f"Found hardcoded CASE-0 reference in {py_file}"
