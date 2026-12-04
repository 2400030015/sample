"""Shared pytest fixtures that work both locally and inside Docker with --network=none."""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from triagelens.main import create_app
from triagelens.settings import Settings


@pytest.fixture(scope="session")
def code_root() -> Path:
    return Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def dataset_dir(tmp_path_factory: pytest.TempPathFactory, code_root: Path) -> Path:
    env_dir = os.getenv("DATA_DIR")
    if env_dir and Path(env_dir).exists():
        return Path(env_dir)

    # Local dev: extract bundled zip from docs/Data and FAQs into a temp dir
    repo_root = code_root.parent
    zip_path = repo_root / "docs" / "Data and FAQs" / "Campus_Grad_AI_Vulnerability_Investigator_upload.zip"
    assert zip_path.exists(), f"Dataset zip not found at {zip_path}"
    extract_base = tmp_path_factory.mktemp("pkg")
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(extract_base)
    return extract_base / "Campus_Grad_AI_Vulnerability_Investigator"


@pytest.fixture()
def test_settings(tmp_path: Path, code_root: Path, dataset_dir: Path) -> Settings:
    return Settings(
        app_port=8080,
        data_dir=dataset_dir,
        variants_dir=code_root / "data" / "variants",
        inventory_path=code_root / "data" / "inventory" / "applications.json",
        config_dir=code_root / "config",
        db_path=tmp_path / "test_triagelens.db",
        llm_provider="mock",
        llm_model="mock-model",
        llm_base_url="http://localhost:0",
        llm_api_key="dummy",
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    app = create_app(test_settings)
    return TestClient(app)
