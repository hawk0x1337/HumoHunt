"""
Typed, environment-driven configuration.

All settings come from environment variables prefixed ``HUMOHUNT_`` (nested with ``__``,
e.g. ``HUMOHUNT_CLICKHOUSE__HOST``) or a local ``.env`` file. Secrets are ``SecretStr``
so they never appear in reprs or logs. Production is fail-closed: missing secrets abort startup.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal, Self

from pydantic import BaseModel, Field, SecretStr, ValidationError, model_validator
from pydantic_settings import BaseSettings, PydanticBaseSettingsSource, SettingsConfigDict
from pydantic_settings.sources import EnvSettingsSource

from humohunt.core.errors import ConfigurationError
from humohunt.privacy import PrivacyMode

MIN_SECRET_KEY_LENGTH = 32
MIN_PASSWORD_LENGTH = 16
PLACEHOLDER_MARKER = "CHANGE_ME"

Environment = Literal["development", "test", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR"]


class ClickHouseSettings(BaseModel):
    host: str = "localhost"
    port: int = Field(default=8123, ge=1, le=65535)
    database: str = "huntagent"
    user: str = "huntagent"
    password: SecretStr = SecretStr("")
    secure: bool = False


class Neo4jSettings(BaseModel):
    uri: str = "bolt://localhost:7687"
    user: str = "neo4j"
    password: SecretStr = SecretStr("")


class PostgresSettings(BaseModel):
    host: str = "localhost"
    port: int = Field(default=5432, ge=1, le=65535)
    database: str = "huntagent"
    user: str = "huntagent"
    password: SecretStr = SecretStr("")
    sslmode: Literal["disable", "prefer", "require", "verify-ca", "verify-full"] = "prefer"


class Settings(BaseSettings):
    privacy_mode: PrivacyMode = PrivacyMode.STANDARD

    model_config = SettingsConfigDict(
        env_prefix="HUMOHUNT_",
        env_nested_delimiter="__",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        hide_input_in_errors=True,  # validation errors must never echo secret values
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Translate only keys. Environment still takes precedence over .env.
        for source in (env_settings, dotenv_settings):
            if isinstance(source, EnvSettingsSource):
                values = dict(source.env_vars)
                for key, value in source.env_vars.items():
                    if key.startswith("huntagent_"):
                        values.setdefault("humohunt_" + key.removeprefix("huntagent_"), value)
                source.env_vars = values
        return init_settings, env_settings, dotenv_settings, file_secret_settings

    # Fail-closed default: development/test must be opted into explicitly.
    env: Environment = "production"
    service_name: str = "humohunt"
    log_level: LogLevel = "INFO"
    log_json: bool = True
    secret_key: SecretStr = SecretStr("")
    otel_exporter_endpoint: str | None = Field(
        default=None, description="OTLP/HTTP collector base URL, e.g. http://otel-collector:4318"
    )
    probe_timeout_seconds: float = Field(default=3.0, gt=0, le=60)
    readiness_cache_seconds: float = Field(default=3.0, ge=0, le=300)

    clickhouse: ClickHouseSettings = Field(default_factory=ClickHouseSettings)
    neo4j: Neo4jSettings = Field(default_factory=Neo4jSettings)
    postgres: PostgresSettings = Field(default_factory=PostgresSettings)

    @model_validator(mode="after")
    def _fail_closed_in_production(self) -> Self:
        if self.env != "production":
            return self
        problems: list[str] = []
        if not self.log_json:
            # Console rendering prints attacker-controlled values verbatim (CWE-117, threat T12).
            problems.append("HUMOHUNT_LOG_JSON must be true")
        for name, secret, min_len in (
            ("HUMOHUNT_SECRET_KEY", self.secret_key, MIN_SECRET_KEY_LENGTH),
            ("HUMOHUNT_CLICKHOUSE__PASSWORD", self.clickhouse.password, MIN_PASSWORD_LENGTH),
            ("HUMOHUNT_NEO4J__PASSWORD", self.neo4j.password, MIN_PASSWORD_LENGTH),
            ("HUMOHUNT_POSTGRES__PASSWORD", self.postgres.password, MIN_PASSWORD_LENGTH),
        ):
            value = secret.get_secret_value()
            if len(value) < min_len:
                problems.append(f"{name} must be at least {min_len} characters")
            if PLACEHOLDER_MARKER in value.upper():
                problems.append(f"{name} still contains the {PLACEHOLDER_MARKER} placeholder")
        if problems:
            # Messages name variables only, never values.
            raise ValueError("Unsafe production configuration: " + "; ".join(problems))
        return self


def _describe_errors(exc: ValidationError) -> str:
    """Renders validation errors without input values (they may contain secrets)."""
    parts = []
    for err in exc.errors(include_input=False, include_url=False, include_context=False):
        loc = ".".join(str(p) for p in err["loc"]) or "settings"
        parts.append(f"{loc}: {err['msg']}")
    return "; ".join(parts)


def load_settings() -> Settings:
    """Builds settings from the environment; validation failures become ConfigurationError."""
    try:
        return Settings()
    except ValidationError as exc:
        raise ConfigurationError(_describe_errors(exc)) from None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings singleton."""
    return load_settings()
