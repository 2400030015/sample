"""Load YAML rules, scoring weights, and thresholds, with deterministic hashing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
import yaml


@dataclass(frozen=True)
class EngineConfig:
    fp_rules: dict[str, Any]
    fp_confidence: dict[str, Any]
    reference_score: dict[str, Any]
    thresholds: dict[str, Any]
    config_hash: str


def load_engine_config(config_dir: Path) -> EngineConfig:
    files = {
        "fp_rules": config_dir / "fp_rules.yaml",
        "fp_confidence": config_dir / "fp_confidence.yaml",
        "reference_score": config_dir / "reference_score.yaml",
        "thresholds": config_dir / "thresholds.yaml",
    }
    loaded: dict[str, Any] = {}
    hasher = hashlib.sha256()
    for key in sorted(files.keys()):
        path = files[key]
        raw = path.read_text(encoding="utf-8")
        hasher.update(key.encode("utf-8"))
        hasher.update(raw.encode("utf-8"))
        loaded[key] = yaml.safe_load(raw) or {}

    return EngineConfig(
        fp_rules=loaded["fp_rules"],
        fp_confidence=loaded["fp_confidence"],
        reference_score=loaded["reference_score"],
        thresholds=loaded["thresholds"],
        config_hash=f"sha256:{hasher.hexdigest()[:16]}",
    )


def hash_result(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest of a serialized result dictionary."""
    clean = {k: v for k, v in payload.items() if k != "result_hash"}
    canonical = json.dumps(clean, sort_keys=True, ensure_ascii=True)
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:16]}"
