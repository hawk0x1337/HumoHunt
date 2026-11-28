from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from pydantic import SecretStr

from huntagent.api.app import create_app
from huntagent.core.config import (
    ClickHouseSettings,
    Environment,
    Neo4jSettings,
    PostgresSettings,
    Settings,
)
from huntagent.storage.health import (
    Probe,
    ProbeResult,
    ReadinessChecker,
    _CallableProbe,
    default_probes,
    run_probes,
)


class _Fixed:
    def __init__(self, name: str, ok: bool) -> None:
        self.name = name
        self._ok = ok

    def check(self) -> ProbeResult:
        return ProbeResult(
            self.name, ok=self._ok, latency_ms=1.0, error=None if self._ok else "AuthError"
        )


def _client(probes: list[Probe], env: Environment = "test") -> TestClient:
    pw = SecretStr("p" * 20)
    settings = Settings(
        env=env,
        secret_key=SecretStr("k" * 40),
        readiness_cache_seconds=0,
        clickhouse=ClickHouseSettings(password=pw),
        neo4j=Neo4jSettings(password=pw),
        postgres=PostgresSettings(password=pw),
    )
    return TestClient(create_app(settings, probes=probes))


def test_health_is_dependency_free_and_discloses_nothing() -> None:
    res = _client([_Fixed("clickhouse", False)]).get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "ok"}
    assert res.headers["X-Content-Type-Options"] == "nosniff"


def test_ready_ok_when_all_probes_pass() -> None:
    probes: list[Probe] = [
        _Fixed("clickhouse", True),
        _Fixed("neo4j", True),
        _Fixed("postgres", True),
    ]
    res = _client(probes).get("/ready")
    assert res.status_code == 200
    assert res.json()["status"] == "ready"
    assert [c["name"] for c in res.json()["checks"]] == ["clickhouse", "neo4j", "postgres"]


def test_ready_503_without_failure_details() -> None:
    res = _client([_Fixed("clickhouse", True), _Fixed("neo4j", False)]).get("/ready")
    assert res.status_code == 503
    body = res.json()
    assert body["status"] == "not_ready"
    assert body["checks"][1] == {"name": "neo4j", "ok": False}
    assert "AuthError" not in res.text


def test_docs_disabled_in_production() -> None:
    client = _client([], env="production")
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_probe_contains_exceptions_and_hides_messages() -> None:
    def explode() -> None:
        raise ConnectionError("password=hunter2 host=10.0.0.5")

    result = _CallableProbe("postgres", explode).check()
    assert result.ok is False
    assert result.error == "ConnectionError"


def test_probes_run_concurrently() -> None:
    def slow() -> None:
        time.sleep(0.3)

    probes: list[Probe] = [_CallableProbe(f"p{i}", slow) for i in range(3)]
    start = time.perf_counter()
    results = run_probes(probes)
    assert all(r.ok for r in results)
    assert time.perf_counter() - start < 0.8


def test_hung_probe_is_cut_off_at_deadline() -> None:
    release = threading.Event()

    def hang() -> None:
        release.wait(30)

    try:
        start = time.perf_counter()
        results = run_probes([_CallableProbe("neo4j", hang), _Fixed("postgres", True)], 0.5)
        elapsed = time.perf_counter() - start
    finally:
        release.set()
    assert elapsed < 2.0
    assert results[0].ok is False
    assert results[0].error == "Timeout"
    assert results[1].ok is True


def test_readiness_is_single_flight_and_cached() -> None:
    calls = 0
    lock = threading.Lock()

    def counted() -> None:
        nonlocal calls
        with lock:
            calls += 1
        time.sleep(0.2)

    checker = ReadinessChecker(
        [_CallableProbe("clickhouse", counted)], ttl_seconds=5, deadline_seconds=2
    )
    with ThreadPoolExecutor(max_workers=20) as pool:
        outcomes = list(pool.map(lambda _: checker.results(), range(40)))
    assert all(o[0].ok for o in outcomes)
    assert calls == 1, f"probe ran {calls} times for 40 concurrent readiness requests"


def test_unreachable_real_stores_report_failure_quickly() -> None:
    s = Settings(probe_timeout_seconds=1.0)
    s.clickhouse.port = 1
    s.postgres.port = 1
    s.neo4j.uri = "bolt://127.0.0.1:1"
    start = time.perf_counter()
    results = run_probes(default_probes(s), deadline_seconds=3.0)
    assert [r.ok for r in results] == [False, False, False]
    assert time.perf_counter() - start < 4.0
