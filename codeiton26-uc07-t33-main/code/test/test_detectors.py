from pathlib import Path
from triagelens.config_loader import load_engine_config
from triagelens.context import ContextEnricher
from triagelens.models import Finding, Recommendation
from triagelens.pipeline import run_investigation
from triagelens.snapshot import SnapshotLoader


def _run_fixture(tmp_path: Path, test_settings, files: dict[str, str], finding: Finding):
    snap_dir = tmp_path / "snap"
    for rel, content in files.items():
        p = snap_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    cfg = load_engine_config(test_settings.config_dir)
    enricher = ContextEnricher(test_settings.inventory_path)
    snap_loader = SnapshotLoader([tmp_path])
    res, _ = run_investigation(finding, enricher.enrich(finding), None, [], snap_loader, cfg, test_settings)
    return res


def test_dead_code_rule_fires(tmp_path: Path, test_settings):
    files = {
        "LegacyRepo.java": """package p;
import org.springframework.jdbc.core.JdbcTemplate;
public class LegacyRepo {
    private JdbcTemplate jdbcTemplate;
    public void legacyMethod(String x) {
        String sql = "SELECT * FROM t WHERE a = '" + x + "'";
        jdbcTemplate.query(sql, (rs, n) -> null);
    }
}
"""
    }
    f = Finding(
        finding_id="FIX-DEAD",
        repository_name="reporting-module",
        primary_cwe="89",
        cwe_name="SQL Injection",
        category_name="Injection",
        scanner_rule_id="CWE-89-SYNTH",
        scanner_message="SQL concat",
        file_name="LegacyRepo.java",
        start_line=6,
        end_line=7,
        source_code_folder="snap",
    )
    res = _run_fixture(tmp_path, test_settings, files, f)
    assert res.recommendation == Recommendation.LIKELY_FALSE_POSITIVE
    assert any(r.rule_id == "FPR-DEAD-01" and r.matched for r in res.rule_results)


def test_test_only_fixture_rule_fires(tmp_path: Path, test_settings):
    files = {
        "src/test/java/p/SampleTest.java": """package p;
public class SampleTest {
    private static final String PASSWORD = "test-only-password";
}
"""
    }
    f = Finding(
        finding_id="FIX-TEST",
        repository_name="warehouse-sync",
        primary_cwe="798",
        cwe_name="Hardcoded Creds",
        category_name="Credentials",
        scanner_rule_id="CWE-798-SYNTH",
        scanner_message="Literal password",
        file_name="src/test/java/p/SampleTest.java",
        start_line=3,
        end_line=3,
        source_code_folder="snap",
    )
    res = _run_fixture(tmp_path, test_settings, files, f)
    assert res.recommendation == Recommendation.LIKELY_FALSE_POSITIVE
    assert any(r.rule_id == "FPR-TEST-01" and r.matched for r in res.rule_results)


def test_cwe89_concat_is_valid_defect(tmp_path: Path, test_settings):
    files = {
        "Ctrl.java": """package p;
import org.springframework.web.bind.annotation.*;
@RestController
public class Ctrl {
    private final Repo repo;
    public Ctrl(Repo repo) { this.repo = repo; }
    @GetMapping("/q")
    public String q(@RequestParam("k") String k) { return repo.find(k); }
}
""",
        "Repo.java": """package p;
import org.springframework.jdbc.core.JdbcTemplate;
public class Repo {
    private JdbcTemplate jdbcTemplate;
    public String find(String k) {
        String sql = "SELECT name FROM users WHERE name = '" + k + "'";
        return jdbcTemplate.queryForObject(sql, String.class);
    }
}
""",
    }
    f = Finding(
        finding_id="FIX-SQLI",
        repository_name="customer-search-service",
        primary_cwe="89",
        cwe_name="SQL Injection",
        category_name="Injection",
        scanner_rule_id="CWE-89-SYNTH",
        scanner_message="Concat SQL",
        file_name="Repo.java",
        start_line=6,
        end_line=7,
        source_code_folder="snap",
    )
    res = _run_fixture(tmp_path, test_settings, files, f)
    assert res.recommendation == Recommendation.LIKELY_VALID_DEFECT
    assert "CD-PARTIAL-PARAM" in res.contradictions


def test_cwe862_unauthenticated_param_identity_is_valid_defect(tmp_path: Path, test_settings):
    files = {
        "Ctrl.java": """package p;
import org.springframework.web.bind.annotation.*;
@RestController
public class Ctrl {
    private final Svc svc;
    public Ctrl(Svc svc) { this.svc = svc; }
    @GetMapping("/doc/{id}")
    public String get(@PathVariable long id, @RequestParam String actorId) {
        return svc.fetch(id, actorId);
    }
}
""",
        "Svc.java": """package p;
public class Svc {
    private final Policy policy;
    private final Repo repo;
    public Svc(Policy policy, Repo repo) { this.policy = policy; this.repo = repo; }
    public String fetch(long id, String actorId) {
        policy.assertCanView(actorId, id);
        return repo.findById(id);
    }
}
""",
        "Policy.java": """package p;
public class Policy {
    public void assertCanView(String actorId, long id) {
        if (actorId == null) throw new RuntimeException("denied");
    }
}
""",
        "Repo.java": """package p;
import org.springframework.stereotype.Repository;
@Repository
public class Repo {
    public String findById(long id) { return "secret"; }
}
""",
    }
    f = Finding(
        finding_id="FIX-PARAM-AUTHZ",
        repository_name="reporting-module",
        primary_cwe="862",
        cwe_name="Missing Authz",
        category_name="Authorization",
        scanner_rule_id="CWE-862-SYNTH",
        scanner_message="No authz in repo",
        file_name="Repo.java",
        start_line=5,
        end_line=5,
        source_code_folder="snap",
    )
    res = _run_fixture(tmp_path, test_settings, files, f)
    assert res.recommendation == Recommendation.LIKELY_VALID_DEFECT
    assert "CD-UNGUARDED-PATH" in res.contradictions


def test_cwe79_direct_unescaped_append_is_valid_defect(tmp_path: Path, test_settings):
    files = {
        "PageCtrl.java": """package p;
import org.springframework.web.bind.annotation.*;
@RestController
public class PageCtrl {
    private final PageView view;
    public PageCtrl(PageView view) { this.view = view; }
    @GetMapping("/page")
    public String render(@RequestParam String bio) { return view.build(bio); }
}
""",
        "PageView.java": """package p;
public class PageView {
    public String build(String bio) {
        StringBuilder html = new StringBuilder();
        html.append("<div>").append(bio).append("</div>");
        return html.toString();
    }
}
""",
    }
    f = Finding(
        finding_id="FIX-XSS-DIRECT",
        repository_name="community-forum",
        primary_cwe="79",
        cwe_name="XSS",
        category_name="XSS",
        scanner_rule_id="CWE-79-SYNTH",
        scanner_message="Unescaped bio appended",
        file_name="PageView.java",
        start_line=4,
        end_line=5,
        source_code_folder="snap",
    )
    res = _run_fixture(tmp_path, test_settings, files, f)
    assert res.recommendation == Recommendation.LIKELY_VALID_DEFECT
    assert "CD-RAW-FIELD" in res.contradictions


def test_cwe306_unconditional_permit_all_is_valid_defect(tmp_path: Path, test_settings):
    files = {
        "AdminCtrl.java": """package p;
import org.springframework.web.bind.annotation.*;
@RestController
public class AdminCtrl {
    @PostMapping("/api/admin/reset")
    public String reset() { return "done"; }
}
""",
        "OpenSecurityConfig.java": """package p;
import org.springframework.context.annotation.*;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
public class OpenSecurityConfig {
    @Bean
    public SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(a -> a.requestMatchers("/api/admin/**").permitAll()).build();
    }
}
""",
    }
    f = Finding(
        finding_id="FIX-AUTHN-OPEN",
        repository_name="device-provisioning",
        primary_cwe="306",
        cwe_name="Missing Auth",
        category_name="Authentication",
        scanner_rule_id="CWE-306-SYNTH",
        scanner_message="No auth on /api/admin/reset",
        file_name="AdminCtrl.java",
        start_line=5,
        end_line=6,
        source_code_folder="snap",
    )
    res = _run_fixture(tmp_path, test_settings, files, f)
    assert res.recommendation == Recommendation.LIKELY_VALID_DEFECT
    assert "CD-UNGUARDED-PATH" in res.contradictions
    assert all(ev.verified for ev in res.evidence)


def test_sca_absent_dependency_rule_fires_when_manifest_present(tmp_path: Path, test_settings):
    files = {
        "pom.xml": "<project><dependencies><dependency><artifactId>guava</artifactId><version>32.0</version></dependency></dependencies></project>",
        "App.java": "package p;\npublic class App {}\n",
    }
    f = Finding(
        finding_id="FIX-SCA",
        repository_name="reporting-module",
        scan_type="SCA",
        component_id="log4j-core",
        affected_version="2.14.1",
        primary_cwe="502",
        cwe_name="Deserialization",
        category_name="Dependency",
        scanner_rule_id="SCA-SYNTH",
        scanner_message="Vulnerable log4j-core 2.14.1",
        file_name="App.java",
        start_line=2,
        end_line=2,
        source_code_folder="snap",
    )
    res = _run_fixture(tmp_path, test_settings, files, f)
    assert any(r.rule_id == "FPR-DEP-01" and r.matched for r in res.rule_results)
