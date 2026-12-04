# Dependencies & Licences (`code/requirements.txt`)

| Package | Version Pin | Purpose | Licence |
|---|---|---|---|
| `fastapi` | `0.115.*` | REST API and server-rendered web routing | MIT |
| `uvicorn[standard]` | `0.32.*` | ASGI HTTP server | BSD-3-Clause |
| `jinja2` | `3.1.*` | Offline HTML/report template rendering | BSD-3-Clause |
| `python-multipart` | `0.0.*` | Multipart CSV/JSON dump upload parsing | Apache-2.0 |
| `pydantic` | `2.*` | Typed schema validation for findings, rules, results | MIT |
| `pyyaml` | `6.*` | Declarative rule and scoring YAML configuration | MIT |
| `tree-sitter` | `0.23.*` | Incremental AST parsing engine (offline wheels) | MIT |
| `tree-sitter-java` | `0.23.*` | Java 17+ grammar (records, switch expressions, annotations) | MIT |
| `httpx` | `0.27.*` | Optional external LLM client & FastAPI TestClient transport | BSD-3-Clause |
| `pytest` | `8.*` | Offline unit, mutation, and end-to-end test runner | MIT |
| `pytest-cov` | `5.*` | Test coverage reporting | MIT |

**Standard Library / Frontend:**
- `sqlite3`, `hashlib`, `csv`, `json`, `pathlib`, `re`, `threading`: Python 3.12 standard library (PSF Licence).
- Frontend UI uses pure self-contained CSS and vanilla JavaScript (`web/static/`) with zero external CDNs or Node runtime dependencies, ensuring 100% offline Docker execution.
