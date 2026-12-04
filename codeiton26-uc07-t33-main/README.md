# TriageLens — AI-Assisted False Positive Investigator (UC07 · Team T33)

> **Wells Fargo Code"IT"On Hackathon 2026 · Use Case 07 · Team T33**
> Explainable, deterministic-first SAST vulnerability investigator with traceable AST evidence, transparent scoring, historical pattern comparison, and mandatory human-in-the-loop disposition.

---

## Table of Contents
- [Problem](#problem)
- [Solution](#solution)
- [Architecture](#architecture)
- [How to run](#how-to-run)
- [Tech stack](#tech-stack)
- [Security](#security)
- [Team](#team)

---

## Problem
Static Application Security Testing (SAST) scanners evaluate code pattern-by-pattern within single methods and frequently miss upstream or cross-file context—such as authorization policies enforced in a service layer, path canonicalization in helper classes, HTML escaping in view mappers, servlet filters registered in configuration beans, or security toggles controlled by runtime properties. Security reviewers and application engineers spend 30–60 minutes per finding manually tracing callers and verifying controls, while still facing the critical risk of mistakenly dismissing a real vulnerability.

## Solution
**TriageLens** turns manual vulnerability triage into a 2-minute evidence review while keeping every final decision strictly with a human reviewer:
- **Intended Users:** Application engineers / security investigators, AppSec reviewers/approvers, and AppSec managers.
- **Core Flow:**
  1. **Ingest & Enrich:** Load the bundled 20 synthetic Java findings (or upload a CSV/JSON dump via `/upload`), validate schemas (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`), deduplicate, and enrich with synthetic application inventory context (`exposure`, `hosting_zone`, `data_classification`).
  2. **Deterministic AST & Graph Investigation:** Parse snapshots using `tree-sitter-java`, locate the flagged sink, build a cross-file call/DI/filter graph, discover related vs. distractor files, trace entry-to-sink execution paths, and run YAML-configurable FP, contradiction (`CD-*`), and evidence-gap (`EG-*`) detectors across all 10 UC07 CWE families plus dead-code and test-only rules.
  3. **Verify, Score & Compare:** Verify 100% of cited files, methods, line ranges, and constructs against the AST index; compare deciding patterns against historical cases (`SUPPORTS` / `CONTRASTS` / `NOT_APPLICABLE`); and compute reproducible `0–100` **FP Confidence** and **Reference Completeness** breakdowns alongside `0.0–1.0` recommendation confidence.
  4. **Human Review & Export:** Analysts review the walkthrough, click any evidence row to inspect source lines, **Accept**, **Override** (with mandatory comment), or **Escalate** (`Needs Further Review`), and export printable HTML, Markdown, or JSON evidence packages backed by an append-only audit trail.

## Architecture
See [`artifacts/arch/architecture.png`](artifacts/arch/architecture.png) and [`artifacts/arch/architecture.md`](artifacts/arch/architecture.md).

TriageLens separates a deterministic, offline-capable investigation core (`ingest`, `context`, `snapshot`, `index`, `investigate`, `detectors`, `rules`, `verify`, `history`, `scoring`, `classify`) from an optional edge LLM narrator (`llm/`, disabled by default and gated by the citation verifier), backed by SQLite persistence (`storage/`, `audit/`, `review/`, `report/`) and a zero-CDN server-rendered FastAPI + Jinja2 web UI (`web/`).

- **Specs & Reports:** [`artifacts/specs/rule_catalogue.md`](artifacts/specs/rule_catalogue.md), [`artifacts/specs/scoring_spec.md`](artifacts/specs/scoring_spec.md), [`artifacts/specs/evaluation_report.md`](artifacts/specs/evaluation_report.md), [`artifacts/specs/responsible_ai_note.md`](artifacts/specs/responsible_ai_note.md), [`artifacts/specs/writeup_2pages.md`](artifacts/specs/writeup_2pages.md), [`artifacts/specs/dependencies.md`](artifacts/specs/dependencies.md).
- **Regression & Evaluation:** Verified continuously against the 12 team regression variants ([`code/data/variants/`](code/data/variants/)), 8 unseen vulnerability-injection mutations ([`code/data/mutations/`](code/data/mutations/)), and the reproducible metrics runner [`code/scripts/eval_metrics.py`](code/scripts/eval_metrics.py).

## How to run
```bash
# Clone
git clone <this-repo-url>
cd <official-repo-folder>

# Build & run with Docker (recommended)
docker build -t triagelens .
docker run --rm --env-file .env.example -p 8080:8080 triagelens
# Open http://localhost:8080  (healthcheck: GET /health)

# Run offline tests inside the Docker image
docker run --rm --network=none triagelens python -m pytest

# Run without Docker
cd code
pip install -r requirements.txt
# Linux/macOS
PYTHONPATH=src uvicorn triagelens.main:app --host 0.0.0.0 --port 8080
# Windows PowerShell
$env:PYTHONPATH="src"; uvicorn triagelens.main:app --host 0.0.0.0 --port 8080

# Run tests & evaluation metrics locally
cd code
pytest
python scripts/eval_metrics.py
```

## Tech stack
- **Frontend:** Server-rendered Jinja2 HTML templates with self-contained CSS and vanilla JavaScript (`code/src/triagelens/web/`), 100% offline with no Node build or external CDN.
- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic v2, PyYAML.
- **Code Analysis:** `tree-sitter` + `tree-sitter-java` (handles Java 17 records, switch expressions, pattern matching) with regex fallback.
- **Database:** SQLite (`findings`, `analysis_runs`, `review_decisions`, append-only `audit_events`).
- **Other (Optional LLM / Testing):** `httpx` optional OpenAI-compatible narrator (`LLM_PROVIDER=none` by default, `mock` in offline tests), `pytest` + `pytest-cov`.

## Security
- **Secrets & Config:** All runtime variables are listed in [`.env.example`](.env.example) with dummy defaults; `.env` is excluded via `.gitignore` and never committed. External LLM calls are off by default (`LLM_PROVIDER=none`), and [`redact_secrets`](code/src/triagelens/llm/narrator.py) masks literal credential strings before any prompt leaves the app.
- **Human Control & Safety:** No endpoint or automated workflow can close, resolve, or delete findings—only a named human reviewer can set `final_disposition`. Any contradiction blocks `LIKELY_FALSE_POSITIVE`.
- **Sandboxed File Access & Container Hardening:** Repository snapshots are read-only and path-traversal-guarded; scanned Java code is never compiled or executed; the Docker container runs as non-root `appuser`. All dataset entities and `example.invalid` URLs are synthetic with no PII.

## Team
Team name and members are in [`submission.yaml`](submission.yaml):
- [Amrutha-Tsavatapalli](https://github.com/Amrutha-Tsavatapalli) — Backend, Ingestion & Review/Audit API
- [rudraksh-kumar](https://github.com/rudraksh-kumar) — AST Indexer, Call-Graph Tracer & Verifier
- [2400030015](https://github.com/2400030015) — CWE Detectors, Rule Catalogue & Scoring Engine
- [Krishna11098](https://github.com/Krishna11098) — Dashboard, Walkthrough UI & Evidence Export
- [diyabajoria](https://github.com/diyabajoria) — Offline QA, Mutation Variants, Evaluation & Docs
