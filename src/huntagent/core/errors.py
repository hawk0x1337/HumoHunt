"""Exception hierarchy. Every error raised by HuntAgent code derives from HuntAgentError."""

from __future__ import annotations


class HuntAgentError(Exception):
    """Base class for all HuntAgent errors."""


class ConfigurationError(HuntAgentError):
    """Invalid or missing configuration. Raised at startup; the process must not continue."""


class StorageUnavailableError(HuntAgentError):
    """A backing store (ClickHouse, Neo4j, Postgres) could not be reached or answered wrongly."""
