"""
Connectivity probes for the three backing stores.

Each probe opens a short-lived connection, runs a trivial read-only query and closes it.
Probes never raise: failures are reported as a ``ProbeResult`` with a sanitized error
(the exception type only; driver messages can contain hostnames or credentials).
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib import import_module
from types import ModuleType
from typing import Protocol

from humohunt.core.config import ClickHouseSettings, Neo4jSettings, PostgresSettings, Settings
from humohunt.core.logging import get_logger
from humohunt.core.telemetry import get_tracer

_log = get_logger(__name__)
_tracer = get_tracer(__name__)


@dataclass(frozen=True, slots=True)
class ProbeResult:
    name: str
    ok: bool
    latency_ms: float
    error: str | None = None


class Probe(Protocol):
    name: str

    def check(self) -> ProbeResult: ...


class _CallableProbe:
    """Wraps a check function with timing, tracing and exception containment."""

    def __init__(self, name: str, fn: Callable[[], None]) -> None:
        self.name = name
        self._fn = fn

    def check(self) -> ProbeResult:
        start = time.perf_counter()
        with _tracer.start_as_current_span(f"probe.{self.name}") as span:
            try:
                self._fn()
            except Exception as exc:  # noqa: BLE001
                latency = (time.perf_counter() - start) * 1000
                span.set_attribute("probe.ok", False)
                _log.warning("storage_probe_failed", store=self.name, error_type=type(exc).__name__)
                return ProbeResult(
                    self.name, ok=False, latency_ms=latency, error=type(exc).__name__
                )
            span.set_attribute("probe.ok", True)
        return ProbeResult(self.name, ok=True, latency_ms=(time.perf_counter() - start) * 1000)


class OptionalStorageDriverError(RuntimeError):
    """A configured external probe requires its optional driver."""


def _driver(name: str) -> ModuleType:
    try:
        return import_module(name)
    except ModuleNotFoundError:
        raise OptionalStorageDriverError("configured_external_driver_unavailable") from None


def clickhouse_probe(cfg: ClickHouseSettings, timeout: float) -> Probe:
    def check() -> None:
        client = _driver("clickhouse_connect").get_client(
            host=cfg.host,
            port=cfg.port,
            username=cfg.user,
            password=cfg.password.get_secret_value(),
            database=cfg.database,
            secure=cfg.secure,
            connect_timeout=timeout,
            send_receive_timeout=timeout,
        )
        try:
            result = client.command("SELECT 1")
            if str(result) != "1":
                raise RuntimeError("unexpected ClickHouse probe result")
        finally:
            client.close()

    return _CallableProbe("clickhouse", check)


def neo4j_probe(cfg: Neo4jSettings, timeout: float) -> Probe:
    def check() -> None:
        # connection_timeout alone does not bound a server that accepts TCP but never answers;
        # the acquisition timeout (default 60 s) must be capped as well.
        driver = _driver("neo4j").GraphDatabase.driver(
            cfg.uri,
            auth=(cfg.user, cfg.password.get_secret_value()),
            connection_timeout=timeout,
            connection_acquisition_timeout=timeout,
            max_transaction_retry_time=0,
        )
        try:
            driver.verify_connectivity()
        finally:
            driver.close()

    return _CallableProbe("neo4j", check)


def postgres_probe(cfg: PostgresSettings, timeout: float) -> Probe:
    def check() -> None:
        with _driver("psycopg").connect(
            host=cfg.host,
            port=cfg.port,
            dbname=cfg.database,
            user=cfg.user,
            password=cfg.password.get_secret_value(),
            sslmode=cfg.sslmode,
            connect_timeout=max(1, math.ceil(timeout)),
            options=f"-c statement_timeout={max(1, int(timeout * 1000))}",
        ) as conn:
            row = conn.execute("SELECT 1").fetchone()
            if row is None or row[0] != 1:
                raise RuntimeError("unexpected Postgres probe result")

    return _CallableProbe("postgres", check)


def default_probes(settings: Settings) -> list[Probe]:
    t = settings.probe_timeout_seconds
    return [
        clickhouse_probe(settings.clickhouse, t),
        neo4j_probe(settings.neo4j, t),
        postgres_probe(settings.postgres, t),
    ]


def run_probes(probes: Sequence[Probe], deadline_seconds: float = 10.0) -> list[ProbeResult]:
    """Run one isolated round. Repeated callers should own a ReadinessChecker."""
    checker = ReadinessChecker(probes, 0, deadline_seconds)
    try:
        return checker.results()
    finally:
        checker.close()


class ReadinessChecker:
    """One active round per checker, including workers that outlive their deadline."""

    def __init__(
        self, probes: Sequence[Probe], ttl_seconds: float, deadline_seconds: float
    ) -> None:
        self._probes = tuple(probes)
        self._ttl = ttl_seconds
        self._deadline = deadline_seconds
        self._condition = threading.Condition()
        self._pending = 0
        self._slots: list[ProbeResult | None] = []
        self._expires = float("-inf")
        self._refresh = float("-inf")
        self._closed = False

    def _check(self, index: int, probe: Probe) -> None:
        try:
            result = probe.check()
        except Exception as exc:  # noqa: BLE001
            result = ProbeResult(probe.name, False, 0, type(exc).__name__)
        with self._condition:
            if time.monotonic() <= self._expires:
                self._slots[index] = result
            self._pending -= 1
            if not self._pending:
                self._refresh = time.monotonic() + self._ttl
            self._condition.notify_all()

    def results(self) -> list[ProbeResult]:
        with self._condition:
            now = time.monotonic()
            if not self._closed and not self._pending and now >= self._refresh:
                self._slots = [None] * len(self._probes)
                self._expires = now + self._deadline
                for index, probe in enumerate(self._probes):
                    worker = threading.Thread(
                        target=self._check,
                        args=(index, probe),
                        daemon=True,
                        name=f"readiness-{probe.name}",
                    )
                    worker.start()
                    self._pending += 1
            self._condition.wait_for(
                lambda: self._closed or not self._pending, max(0, self._expires - now)
            )
            if self._closed:
                return [ProbeResult(p.name, False, 0, "Closed") for p in self._probes]
            return [
                value or ProbeResult(p.name, False, self._deadline * 1000, "Timeout")
                for p, value in zip(self._probes, self._slots, strict=True)
            ]

    def close(self) -> None:
        """Reject future rounds and release waiters. Active drivers own their cleanup."""
        with self._condition:
            self._closed = True
            self._condition.notify_all()
