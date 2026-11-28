from __future__ import annotations

import os

import pytest


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """Unit tests never read the developer's .env or HUNTAGENT_* variables."""
    if os.environ.get("HUNTAGENT_RUN_INTEGRATION") == "1":
        return
    for key in list(os.environ):
        if key.startswith("HUNTAGENT_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))  # no stray .env picked up
    # Code defaults to production (fail closed); unit tests opt into the "test" environment.
    # Tests of production behaviour set HUNTAGENT_ENV=production explicitly.
    monkeypatch.setenv("HUNTAGENT_ENV", "test")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if os.environ.get("HUNTAGENT_RUN_INTEGRATION") == "1":
        return
    skip = pytest.mark.skip(
        reason="integration: run `docker compose up -d --wait`, set HUNTAGENT_RUN_INTEGRATION=1"
    )
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip)
