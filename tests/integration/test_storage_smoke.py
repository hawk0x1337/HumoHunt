"""Smoke tests against the real docker compose stack (HUNTAGENT_RUN_INTEGRATION=1)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from huntagent.api.app import create_app
from huntagent.core.config import load_settings
from huntagent.storage.health import default_probes, run_probes

pytestmark = pytest.mark.integration


def test_every_store_answers() -> None:
    results = {r.name: r for r in run_probes(default_probes(load_settings()))}
    assert set(results) == {"clickhouse", "neo4j", "postgres"}
    for name, r in results.items():
        assert r.ok, f"{name} probe failed: {r.error}"


def test_ready_endpoint_against_stack() -> None:
    res = TestClient(create_app(load_settings())).get("/ready")
    assert res.status_code == 200, res.text
