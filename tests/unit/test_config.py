from __future__ import annotations

import pytest

from huntagent.core.config import Settings, load_settings
from huntagent.core.errors import ConfigurationError

STRONG_KEY = "k" * 40
STRONG_PW = "p" * 20


def _set_complete_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUNTAGENT_ENV", "production")
    monkeypatch.setenv("HUNTAGENT_SECRET_KEY", STRONG_KEY)
    for store in ("CLICKHOUSE", "NEO4J", "POSTGRES"):
        monkeypatch.setenv(f"HUNTAGENT_{store}__PASSWORD", STRONG_PW)


def test_default_environment_is_production_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HUNTAGENT_ENV")
    with pytest.raises(ConfigurationError, match="Unsafe production configuration"):
        load_settings()


def test_test_environment_defaults() -> None:
    s = Settings()
    assert s.env == "test"
    assert s.clickhouse.port == 8123


def test_nested_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUNTAGENT_CLICKHOUSE__HOST", "ch.internal")
    monkeypatch.setenv("HUNTAGENT_POSTGRES__PORT", "6543")
    s = Settings()
    assert s.clickhouse.host == "ch.internal"
    assert s.postgres.port == 6543


def test_secrets_never_in_repr(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUNTAGENT_NEO4J__PASSWORD", "hunter2-super-secret")
    s = Settings()
    assert "hunter2-super-secret" not in repr(s)
    assert "hunter2-super-secret" not in str(s.model_dump())


def test_production_fails_closed_without_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUNTAGENT_ENV", "production")
    with pytest.raises(ConfigurationError) as exc:
        load_settings()
    msg = str(exc.value)
    assert "HUNTAGENT_SECRET_KEY" in msg
    assert "HUNTAGENT_POSTGRES__PASSWORD" in msg


def test_production_rejects_short_secret_and_passwords(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_complete_production(monkeypatch)
    monkeypatch.setenv("HUNTAGENT_SECRET_KEY", "short")
    monkeypatch.setenv("HUNTAGENT_NEO4J__PASSWORD", "pw")
    with pytest.raises(ConfigurationError) as exc:
        load_settings()
    assert "HUNTAGENT_SECRET_KEY must be at least 32" in str(exc.value)
    assert "HUNTAGENT_NEO4J__PASSWORD must be at least 16" in str(exc.value)


def test_production_accepts_complete_config(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_complete_production(monkeypatch)
    assert load_settings().env == "production"


def test_invalid_port_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HUNTAGENT_CLICKHOUSE__PORT", "70000")
    with pytest.raises(ConfigurationError, match=r"clickhouse\.port"):
        load_settings()
