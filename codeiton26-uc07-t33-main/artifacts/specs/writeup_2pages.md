# TriageLens: Explainable AI Vulnerability Investigator (UC07 Technical Summary)

## 1. Problem & Approach
Static Application Security Testing (SAST) scanners evaluate code method-by-method and routinely generate false positives when security controls sit upstream in controllers, services, mappers, servlet filters, or configuration beans. Manually reconstructing call paths and verifying whether a control is actually enforced across *all* entry points takes 30–60 minutes per finding.

**TriageLens** turns manual triage into a 2-minute evidence review without automating closure. Instead of dumping raw files into an LLM prompt, TriageLens uses a **deterministic AST-first architecture** (`tree-sitter-java`) paired with YAML-configured rules, transparent scoring, historical pattern comparison, and an optional citation-verified LLM narrative layer.

## 2. How TriageLens Discovers Related Files
Given a finding (`file_name`, `start_line..end_line`, `scanner_rule_id`, `primary_cwe`), the investigator:
1. **Parses all `.java` files** in the read-only snapshot using `tree-sitter-java` (supporting Java 17 `record` types, switch expressions, pattern matching, and annotations, with a regex fallback if parsing fails).
2. **Locates the sink & enclosing symbol** (method or credential field) and verifies that the flagged lines contain a sink pattern matching the scanner rule.
3. **Constructs a cross-file call & DI graph**: resolves constructor-injected fields, method calls, `this::` references, `@Bean` instantiations, `FilterRegistrationBean` URL patterns, and `SecurityFilterChain` configurations.
4. **Walks UP and DOWN**: traverses upward from the sink to all entry points (`@RestController` mappings, `@Scheduled` jobs, servlet filters, `@Configuration` beans) and downward into helper validators, policies, mappers, and encoders. Unreachable `.java` files are explicitly separated as **distractor files**.

## 3. How the Investigator Reasons & Handles Uncertainty
For each CWE family (`22`, `79`, `89`, `285`, `306`, `434`, `532`, `601`, `798`, `862`) plus universal dead-code (`FPR-DEAD-01`) and test-only (`FPR-TEST-01`) rules, TriageLens evaluates three categories of detectors:
- **Supporting FP Controls**: e.g., verifying that *every* entry-to-sink path passes through a policy check using an authenticated principal (`FPR-AUTHZ-01`), that `normalize() + startsWith(base)` precedes file I/O (`FPR-SAN-PATH`), or that every user-controlled HTML field is escaped upstream (`FPR-SAN-HTML`).
- **Contradiction Detectors (`CD-*`)**: detect when a validator is insufficient (length-only SQL checks, prefix-only path checks, substring redirect checks), when *one* endpoint skips a policy (`CD-UNGUARDED-PATH`), or when an unused `@ConfigurationProperties` class masks a hardcoded literal (`CD-UNUSED-EXTERNAL-CONFIG`). Any contradiction caps FP confidence at `30` and blocks `LIKELY_FALSE_POSITIVE`.
- **Evidence-Gap Detectors (`EG-*`)**: detect interfaces with no local implementation (`EG-UNRESOLVED-IMPL`), imports from unavailable packages (`EG-EXTERNAL-LIB`), or runtime toggles without defaults (`@ConditionalOnProperty`, `EG-RUNTIME-TOGGLE`). When a deciding gap exists without a contradicting defect, TriageLens classifies the finding as `NEEDS_MORE_EVIDENCE` with an itemized missing-information checklist.

Every evidence item is passed through a **Citation Verifier** confirming that the file, method, line range, and code tokens actually exist in the parsed `CodeIndex`. Two independent `0–100` scores (`FP Confidence` and `Reference Completeness Score`) are computed deterministically with factor-by-factor breakdowns.

## 4. Using Historical Cases Without Copying Dispositions
Historical records (`04_historical_cases/`) are filtered by `primary_cwe` and evaluated against the **deciding detail** extracted from the current code. TriageLens marks each precedent as `SUPPORTS`, `CONTRASTS`, or `NOT_APPLICABLE` with an explicit explanation—for example, contrasting `CASE-006` with `HIST-001` because `exportPeriod()` omits the policy check that `summary()` enforces. Historical outcomes never override current code evidence and contribute at most `±6` points.

## 5. Known Limitations
- **Language & framework scope**: Supports Java / Spring patterns across the 10 UC07 CWE families.
- **Intra-snapshot boundary**: Does not trace cross-microservice network calls or external runtime artifacts not included in the snapshot.
- **Lightweight taint**: Tracks request-derived parameters and field flows structurally rather than performing full path-sensitive symbolic execution.
- **Synthetic inventory & VCS**: Application context (`applications.json`) is team-created synthetic data; commit/branch hashes cannot be verified against a live Git remote and incur a documented `-3` penalty.
