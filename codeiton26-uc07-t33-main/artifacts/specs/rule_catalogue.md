# TriageLens False-Positive Rule Catalogue (`config/fp_rules.yaml`)

> **Wells Fargo Code"IT"On Hackathon 2026 · Use Case 07 · Team T33**

All rules are defined declaratively in [`code/config/fp_rules.yaml`](../../code/config/fp_rules.yaml) and evaluated deterministically against the `tree-sitter-java` AST index and call graph. Every rule match records concrete evidence IDs, file/method/line locations, assumptions, and any contradicting indicators.

---

## 1. False-Positive Rules

| Rule ID | Family | CWEs | Required Evidence | Disqualifying Evidence | Assumptions | Weight |
|---|---|---|---|---|---|---|
| `FPR-DEAD-01` | Unreachable / dead code | `*` | Flagged method has zero callers in the snapshot and is not an entry point, `@Bean`, lifecycle hook, `@Scheduled`, or interface impl | Any caller in call graph or invocation; entry-point annotations | Snapshot includes all callers for the component | +35 |
| `FPR-TEST-01` | Non-production / test-only path | `*` | File under `test/` or `src/test/`, `*Test`/`*Fixture` naming, or `@Profile("test")`, with zero production references | Referenced from production code | Test sources are excluded from production artifacts | +35 |
| `FPR-AUTHZ-01` | Upstream authorization | `862`, `285` | On **every** traced path from entry points to sink, a policy/ownership check (or `@PreAuthorize`) runs before the sink using an authenticated principal | `CD-UNGUARDED-PATH`, request-supplied identity, or `EG-EXTERNAL-LIB` | Spring Security populates principal; policy classes behave as written | +35 |
| `FPR-AUTHN-01` | Upstream authentication boundary | `306` | Unconditional `FilterRegistrationBean` covering endpoint URL pattern or unconditional `SecurityFilterChain` enforcing auth/role/mTLS | `CD-UNGUARDED-PATH` or `EG-RUNTIME-TOGGLE` | Servlet filter precedence is honoured | +35 |
| `FPR-SAN-SQL` | Sanitised SQL input | `89` | All dynamic values bound via `?` placeholders; dynamic SQL identifiers originate strictly from server-side allowlist `Map` or `enum` | `CD-PARTIAL-PARAM` or `EG-UNRESOLVED-IMPL` | `JdbcTemplate` parameter binding escapes bound arguments | +35 |
| `FPR-SAN-PATH` | Sanitised file path | `22` | `normalize()` followed by `startsWith(base)` containment on the resolved `Path` plus `isAbsolute()` rejection prior to file I/O | `CD-PREFIX-PATH` | Base storage root resolves to a trusted non-symlinked directory | +35 |
| `FPR-SAN-HTML` | Sanitised HTML output | `79` | Every user-controlled field reaching the HTML sink is HTML-escaped upstream (`HtmlUtils.htmlEscape` or equivalent `& < > " '` escaper) | `CD-RAW-FIELD` or `EG-EXTERNAL-LIB` | HTML escaper neutralizes all markup metacharacters | +35 |
| `FPR-SAN-REDIR` | Sanitised redirect target | `601` | Parsed via `new URI(...)`, scheme checked (`https`), userinfo rejected, relative paths block `//`, and exact host allowlist enforced | `CD-SUBSTRING-HOST` | Allowlist host constants are trusted domains | +35 |
| `FPR-SAN-UPLOAD` | Sanitised file upload | `434` | Magic-byte content sniffing matches declared type, server-generated `UUID` filename used, and storage directory is outside static served paths | `CD-CLIENT-FILENAME` | Attachment directory is not mapped to static web handlers | +35 |
| `FPR-SAN-LOG` | Sanitised logging | `532` | Logged object's `toString()` masks sensitive fields (`maskCardNumber`, `maskEmail`) and no raw sensitive getters are logged | `CD-RAW-FIELD` | SLF4J `{}` placeholder renders via `toString()` | +35 |
| `FPR-SEC-01` | Externalized secret | `798` | Credential injected via `@Value` / `@ConfigurationProperties` / `System.getenv` and bound directly at the sink | `CD-LITERAL-CREDENTIAL` or `CD-UNUSED-EXTERNAL-CONFIG` | External config properties come from a secure secret store | +35 |
| `FPR-DEP-01` | Absent dependency / version | SCA | Vulnerable dependency absent from manifest or outside affected range | Vulnerable version present | Manifest matches build (inactive when no manifests exist) | +35 |
| `FPR-CONF-01` | Safe deployment config | `306`, `22`, `434` | Security-deciding property fixed to safe value in available config and corroborated by inventory context | `EG-RUNTIME-TOGGLE` | Deployment inventory reflects active environment | +20 |

---

## 2. Contradiction Detectors (Push toward `LIKELY_VALID_DEFECT`)

| ID | Meaning |
|---|---|
| `CD-UNGUARDED-PATH` | At least one execution path from an entry point to the sink omits the authorization/authentication check |
| `CD-PARTIAL-PARAM` | SQL binds some parameters while concatenating user-derived strings (length checks do not neutralize SQLi) |
| `CD-RAW-FIELD` | At least one user-controlled or sensitive field reaches an HTML or logging sink unescaped/unmasked |
| `CD-SUBSTRING-HOST` | Redirect validation accepts `startsWith("/")` without blocking `//` or uses `.contains()` on host/URL |
| `CD-PREFIX-PATH` | Path validation checks prefix/extension strings without `normalize()` + `startsWith(base)` containment |
| `CD-LITERAL-CREDENTIAL` | Hardcoded string literal credential is passed to a DataSource or client |
| `CD-UNUSED-EXTERNAL-CONFIG` | `@ConfigurationProperties` class exists in snapshot but is never injected/used at the sink |
| `CD-CLIENT-FILENAME` | Upload keeps client filename/extension without magic-byte sniffing or stores under a web-served root |

---

## 3. Evidence-Gap Detectors (Push toward `NEEDS_MORE_EVIDENCE`)

| ID | Meaning |
|---|---|
| `EG-UNRESOLVED-IMPL` | Deciding call delegates to an interface with no implementation in the snapshot |
| `EG-EXTERNAL-LIB` | Deciding control depends on an unavailable external package import (e.g. `io.hackathon.sample.*`, `org.demo.security.*`) |
| `EG-RUNTIME-TOGGLE` | Security behaviour depends on `@ConditionalOnProperty` / `@Profile` / `@Value` without default |
| `EG-SCANNER-LOCATION` | Flagged file or line range could not be verified against a matching sink |
| `EG-INVENTORY-MISSING` | Repository/application entry absent from synthetic inventory |
| `EG-PARSE-FAILURE` | Java file required regex fallback parsing |
