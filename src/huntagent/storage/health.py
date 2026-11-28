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
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass
from typing import Protocol

import clickhouse_connect
import psycopg
from neo4j import GraphDatabase

from huntagent.core.config import ClickHouseSettings, Neo4jSettings, PostgresSettings, Settings
from huntagent.core.logging import get_logger
from huntagent.core.telemetry import get_tracer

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
            except Exception as exc:  # noqa: BLE001 - a probe must report, never raise
                latency = (time.perf_counter() - start) * 1000
                span.set_attribute("probe.ok", False)
                _log.warning("storage_probe_failed", store=self.name, error_type=type(exc).__name__)
                return ProbeResult(
                    self.name, ok=False, latency_ms=latency, error=type(exc).__name__
                )
            span.set_attribute("probe.ok", True)
        return ProbeResult(self.name, ok=True, latency_ms=(time.perf_counter() - start) * 1000)


def clickhouse_probe(cfg: ClickHouseSettings, timeout: float) -> Probe:
    def check() -> None:
        client = clickhouse_connect.get_client(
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
        driver = GraphDatabase.driver(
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
        with psycopg.connect(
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
    """
    Runs all probes concurrently and returns within ``deadline_seconds`` regardless of driver
    behaviour: probes still running at the deadline are reported as failed (``Timeout``).
    Their threads are abandoned, not joined, so a hung driver cannot block the caller.
    """
    if not probes:
        return []
    pool = ThreadPoolExecutor(max_workers=len(probes), thread_name_prefix="probe")
    try:
        futures = [pool.submit(p.check) for p in probes]
        wait(futures, timeout=deadline_seconds)
        results: list[ProbeResult] = []
        for probe, fut in zip(probes, futures, strict=True):
            if fut.done():
                results.append(fut.result())
            else:
                _log.warning("storage_probe_deadline_exceeded", store=probe.name)
                results.append(
                    ProbeResult(
                        probe.name, ok=False, latency_ms=deadline_seconds * 1000, error="Timeout"
                    )
                )
        return results
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


class ReadinessChecker:
    """
    Single-flight, cached readiness evaluation for the public ``/ready`` endpoint.

    At most one probe round runs at a time; concurrent callers wait for it and share the result,
    and results are reused for ``ttl_seconds``. An unauthenticated client therefore cannot make
    the service open more than one set of database connections per TTL window (threat T4/DoS).
    """

    def __init__(
        self, probes: Sequence[Probe], ttl_seconds: float, deadline_seconds: float
    ) -> None:
        self._probes = list(probes)
        self._ttl = ttl_seconds
        self._deadline = deadline_seconds
        self._lock = threading.Lock()
        self._cached: list[ProbeResult] | None = None
        self._cached_at = float("-inf")

    def results(self) -> list[ProbeResult]:
        with self._lock:
            if self._cached is not None and time.monotonic() - self._cached_at < self._ttl:
                return self._cached
            self._cached = run_probes(self._probes, self._deadline)
            self._cached_at = time.monotonic()
            return self._cached
