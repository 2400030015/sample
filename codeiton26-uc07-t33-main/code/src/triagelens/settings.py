"""Runtime settings resolved from environment variables and repo layout."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass
from pathlib import Path


def _default_repo_root() -> Path:
    # code/src/triagelens/settings.py -> parents[3] is repo root (or /app in Docker)
    here = Path(__file__).resolve()
    if (here.parents[2] / "config").exists():
        return here.parents[2]  # /app or <repo>/code
    return here.parents[3]


@dataclass(frozen=True)
class Settings:
    app_port: int
    data_dir: Path
    variants_dir: Path
    inventory_path: Path
    config_dir: Path
    db_path: Path
    llm_provider: str
    llm_model: str
    llm_base_url: str
    llm_api_key: str

    @classmethod
    def from_env(cls) -> "Settings":
        base = _default_repo_root()
        # Support both Docker (/app/data/package/...) and local dev (<repo>/code/data/...)
        default_pkg = base / "data" / "package" / "Campus_Grad_AI_Vulnerability_Investigator"
        if not default_pkg.exists():
            # Fallback to extracted scratch or repo docs zip auto-extraction dir
            alt_pkg = base / "data" / "Campus_Grad_AI_Vulnerability_Investigator"
            if alt_pkg.exists():
                default_pkg = alt_pkg

        data_dir = Path(os.getenv("DATA_DIR", str(default_pkg)))
        variants_dir = Path(os.getenv("VARIANTS_DIR", str(base / "data" / "variants")))
        inventory_path = Path(os.getenv("INVENTORY_PATH", str(base / "data" / "inventory" / "applications.json")))
        config_dir = Path(os.getenv("CONFIG_DIR", str(base / "config")))
        default_db = Path(tempfile.gettempdir()) / "triagelens.db"
        db_path = Path(os.getenv("DB_PATH", "/tmp/triagelens.db" if os.name != "nt" else str(default_db)))

        return cls(
            app_port=int(os.getenv("APP_PORT", "8080")),
            data_dir=data_dir,
            variants_dir=variants_dir,
            inventory_path=inventory_path,
            config_dir=config_dir,
            db_path=db_path,
            llm_provider=os.getenv("LLM_PROVIDER", "none").lower(),
            llm_model=os.getenv("LLM_MODEL", "changeme"),
            llm_base_url=os.getenv("LLM_BASE_URL", "changeme"),
            llm_api_key=os.getenv("LLM_API_KEY", "changeme"),
        )
