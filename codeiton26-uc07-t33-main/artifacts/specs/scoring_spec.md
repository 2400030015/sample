# TriageLens Scoring & Classification Specification

> Configured in [`code/config/fp_confidence.yaml`](../../code/config/fp_confidence.yaml), [`code/config/reference_score.yaml`](../../code/config/reference_score.yaml), and [`code/config/thresholds.yaml`](../../code/config/thresholds.yaml).
> **Disclaimer:** Neither score constitutes risk acceptance or automated approval. A human reviewer must set every final disposition.

---

## 1. False Positive Confidence Score (`0–100`)

Measures the strength of the false-positive hypothesis starting from a neutral prior of **50**:

| Factor | Contribution | Config Key |
|---|---|---|
| Base neutral prior | `50` | `base_score` |
| Primary FP rule fully satisfied on all paths | `+35` | `primary_fp_rule_satisfied` |
| Additional independent defense-in-depth controls | `+5` each (max `+10`) | `additional_defense_in_depth_per_control` |
| Scanner `known_limitation` demonstrably applies | `+5` | `scanner_limitation_applies` |
| Historical precedent supports FP on deciding detail | `+3` each (max `+6`) | `historical_supports_per_case` |
| Partial FP rule match (control present, path unproven) | `+10` | `partial_fp_rule_satisfied` |
| Contradiction detector fires | `-40` each | `contradiction_penalty` |
| Historical precedent contrasts FP / supports valid defect | `-3` each (max `-6`) | `historical_contrasts_per_case` |
| Synthetic commit/branch unverifiable against live VCS | `-3` | `unverifiable_commit_branch_penalty` |
| Unknown runtime toggle (`EG-RUNTIME-TOGGLE`) | `-15` | `unknown_runtime_toggle_penalty` |
| Application inventory context missing | `-5` | `missing_inventory_penalty` |
| Scanner location unverified | `-10` | `unverified_scanner_location_penalty` |
| Contradiction cap | Max `30` when any contradiction fires | `contradiction_cap` |
| Bounds clamp | `[0, 100]` | `min_score`, `max_score` |

---

## 2. Reference Completeness Score (`0–100`)

Measures evidence completeness, path traceability, and symbol verification:

| Factor | Points |
|---|---|
| Scanner file + lines verified with matching sink | `+15` |
| Entry point identified (`@RestController`, `@Bean`, filter, etc.) | `+15` |
| Complete execution path(s) entry -> sink traced | `+20` |
| Deciding control (or absence) located with file + method + line range | `+20` |
| All cited symbols verified by the citation verifier | `+15` |
| Relevant wiring/dependencies inspected | `+10` |
| Historical comparison performed (including none relevant) | `+5` |
| **Penalties:** unresolved class/interface on deciding path (`-15` each); regex parse fallback (`-5` per file); rejected LLM claim (`-5` each, max `-15`) | |

---

## 3. Classification Rules & Calibrated Confidence (`0.0–1.0`)

```text
if deciding_gap and no contradiction:
    recommendation = NEEDS_MORE_EVIDENCE
elif fp_confidence >= 75 and reference_score >= 65 and no contradiction:
    recommendation = LIKELY_FALSE_POSITIVE
elif fp_confidence <= 30:
    recommendation = LIKELY_VALID_DEFECT
elif fp_confidence >= 75 and reference_score < 65:
    recommendation = NEEDS_MORE_EVIDENCE   # "high FP, weak references" guard
else:
    recommendation = NEEDS_MORE_EVIDENCE
```

**Recommendation confidence (`0.0–1.0`):**
- `LIKELY_FALSE_POSITIVE`: `min(fp_confidence, reference_score) / 100`
- `LIKELY_VALID_DEFECT`: `max(0.50, ((100 - fp_confidence) / 100) * (reference_score / 100))`
- `NEEDS_MORE_EVIDENCE`: `0.40 + 0.40 * (reference_score / 100)`

Every analysis run stores `config_hash` (SHA-256 over all YAML configs) and `result_hash` (canonical SHA-256 of the result JSON) to guarantee 100% reproducibility.
