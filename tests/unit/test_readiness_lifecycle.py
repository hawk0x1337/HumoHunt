import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from humohunt.api.app import create_app
from humohunt.core.config import Settings
from humohunt.storage.health import ReadinessChecker, _CallableProbe


def test_close_releases_waiter_before_driver_returns() -> None:
    entered, release = threading.Event(), threading.Event()

    def block() -> None:
        entered.set()
        release.wait()

    checker = ReadinessChecker([_CallableProbe("blocked", block)], 0, 30)
    with ThreadPoolExecutor(1) as pool:
        response = pool.submit(checker.results)
        try:
            assert entered.wait(2)
            checker.close()
            assert response.result(timeout=2)[0].error == "Closed"
            assert checker.results()[0].error == "Closed"
        finally:
            release.set()


def test_recovery_uses_fresh_operation() -> None:
    available = False

    def check() -> None:
        if not available:
            raise ConnectionError

    checker = ReadinessChecker([_CallableProbe("store", check)], 0, 2)
    assert not checker.results()[0].ok
    available = True
    assert checker.results()[0].ok
    checker.close()


@pytest.mark.parametrize("count", [100, 1000])
def test_stalled_http_round_is_bounded(count: int) -> None:
    release = threading.Event()
    calls = 0

    def block() -> None:
        nonlocal calls
        calls += 1
        release.wait()

    app = create_app(
        Settings(probe_timeout_seconds=0.01, readiness_cache_seconds=0),
        [_CallableProbe("phase011", block)],
    )

    async def exercise() -> None:
        transport = httpx.ASGITransport(app=app)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://fixture") as client,
        ):
            first = await client.get("/ready")
            assert first.status_code == 503
            start = time.perf_counter()
            for _offset in range(0, count, 10):
                responses = await asyncio.gather(*(client.get("/ready") for _ in range(10)))
                assert all(r.status_code == 503 for r in responses)
            duration = time.perf_counter() - start
            workers = sum(t.name == "readiness-phase011" for t in threading.enumerate())
            assert calls == workers == 1
            waiting = sum(task.get_name() == "readiness-round" for task in asyncio.all_tasks())
            assert waiting == 0
            assert (await client.get("/health")).status_code == 200
            print(f"requests={count} seconds={duration:.3f} workers={workers} calls={calls}")  # noqa: T201

    try:
        asyncio.run(exercise())
    finally:
        release.set()
