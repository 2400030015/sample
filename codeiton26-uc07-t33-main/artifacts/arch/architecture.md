# TriageLens Architecture Overview

![TriageLens Architecture](architecture.png)

## Component Flow
1. **Ingestion & Validation (`ingest/`)**: Parses per-case JSONs (`02_current_vulnerabilities/`) as well as uploaded CSV/JSON dumps, supporting `CRITICAL/HIGH/MEDIUM/LOW` severities, optional PDF fields mapped to `null`, schema validation, and deduplication.
2. **Context Enrichment (`context/`)**: Joins each finding to `code/data/inventory/applications.json` by `application_id` or `repository_name` to supply exposure, hosting zone, auth pattern, and data classification.
3. **Read-Only Snapshot Loader & AST Indexer (`snapshot/`, `index/`)**: Safely resolves local Java folders (blocking path traversal) and parses every `.java` file using `tree-sitter-java` (with regex fallback) into classes, records, methods, annotations, `@Value` properties, calls, and external imports.
4. **Structural Investigator & Rules Engine (`investigate/`, `detectors/`, `rules/`)**: Builds a cross-file call/DI graph, traces BFS execution paths from entry points (`@RestController`, filters, `@Configuration`, `@Scheduled`) to flagged sinks, classifies unvisited files as distractors, and runs universal (`FPR-DEAD-01`, `FPR-TEST-01`) plus CWE-specific detectors (`CD-*` contradictions, `EG-*` evidence gaps).
5. **Citation Verifier & Historical Matcher (`verify/`, `history/`)**: Confirms every cited file, method, line range, and code construct exists in the parsed `CodeIndex`; evaluates historical cases of the same CWE for deciding-detail overlap (`SUPPORTS` / `CONTRASTS` / `NOT_APPLICABLE`).
6. **Deterministic Scoring, Classification & Optional LLM (`scoring/`, `classify/`, `llm/`)**: Computes transparent `0–100` FP Confidence and Reference Completeness breakdowns from YAML config, applies asymmetric safety guards, and optionally generates a secret-redacted narrative checked by the verifier (`LLM_PROVIDER=none` by default).
7. **Human Review, Audit Trail & Reporting (`review/`, `audit/`, `report/`, `storage/`)**: Persists runs in SQLite, requires a named reviewer to `ACCEPT`, `OVERRIDE` (with comment), or `ESCALATE`, logs every action to an append-only audit trail, and exports printable HTML, Markdown, and JSON evidence packages.
