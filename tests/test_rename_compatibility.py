from pathlib import Path

import pytest

from humohunt.core.config import Settings
from humohunt.privacy import PrivacyMode, resolve_mode


def test_legacy_settings_are_read_with_new_key_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HUNTAGENT_ENV", "test")
    monkeypatch.setenv("HUNTAGENT_POSTGRES__PORT", "5433")
    monkeypatch.setenv("HUMOHUNT_POSTGRES__PORT", "5434")
    (tmp_path / ".env").write_text(
        "HUNTAGENT_POSTGRES__HOST=legacy-db\nHUMOHUNT_LOG_LEVEL=INFO\n",
        encoding="utf-8",
    )
    settings = Settings()
    assert settings.env == "test"
    assert settings.postgres.port == 5434
    assert settings.postgres.host == "legacy-db"
    assert settings.postgres.database == "huntagent"


def test_legacy_privacy_does_not_fall_back_to_standard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("HUMOHUNT_PRIVACY_MODE", raising=False)
    monkeypatch.delenv("HUNTAGENT_PRIVACY_MODE", raising=False)
    (tmp_path / ".env").write_text("HUNTAGENT_PRIVACY_MODE=strict\n", encoding="utf-8")
    assert resolve_mode() is PrivacyMode.STRICT
    monkeypatch.setenv("HUMOHUNT_PRIVACY_MODE", "standard")
    assert resolve_mode() is PrivacyMode.STANDARD
