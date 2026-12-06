"""Exception hierarchy. Every error raised by HumoHunt code derives from HumoHuntError."""

from __future__ import annotations


class HumoHuntError(Exception):
    """Base class for all HumoHunt errors."""


class ConfigurationError(HumoHuntError):
    """Invalid or missing configuration. Raised at startup; the process must not continue."""


class StorageUnavailableError(HumoHuntError):
    """A backing store (ClickHouse, Neo4j, Postgres) could not be reached or answered wrongly."""
