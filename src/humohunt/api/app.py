"""
FastAPI application factory.

Phase 0 exposes only operational endpoints:
- ``GET /health`` — liveness: the process is up (no dependency checks, no version disclosure).
- ``GET /ready``  — readiness: all backing stores answer; 503 otherwise.

``/ready`` is unauthenticated (orchestrators call it), so it is cached and single-flight and
reveals only per-store ok/not-ok. Failure details (exception type, latency) go to the logs.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from humohunt import __version__
from humohunt.core.config import Settings, get_settings
from humohunt.storage.health import Probe, ProbeResult, ReadinessChecker, default_probes


class HealthResponse(BaseModel):
    status: str


class ProbeOut(BaseModel):
    name: str
    ok: bool


class ReadinessResponse(BaseModel):
    status: str
    checks: list[ProbeOut]


def create_app(
    settings: Settings | None = None,
    probes: Sequence[Probe] | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    checker = ReadinessChecker(
        list(probes) if probes is not None else default_probes(cfg),
        ttl_seconds=cfg.readiness_cache_seconds,
        deadline_seconds=cfg.probe_timeout_seconds + 2.0,
    )
    exposes_docs = cfg.env != "production"

    pending: asyncio.Task[list[ProbeResult]] | None = None

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            checker.close()
            if pending is not None and not pending.done():
                await asyncio.shield(pending)

    app = FastAPI(
        lifespan=lifespan,
        title="HumoHunt",
        version=__version__,
        docs_url="/docs" if exposes_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if exposes_docs else None,
    )

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health", response_model=HealthResponse)
    async def health() -> HealthResponse:
        return HealthResponse(status="ok")

    @app.get("/ready", response_model=ReadinessResponse)
    async def ready() -> JSONResponse:
        nonlocal pending
        if pending is None or pending.done():
            pending = asyncio.create_task(
                run_in_threadpool(checker.results), name="readiness-round"
            )
        results = await asyncio.shield(pending)
        body = ReadinessResponse(
            status="ready" if all(r.ok for r in results) else "not_ready",
            checks=[ProbeOut(name=r.name, ok=r.ok) for r in results],
        )
        return JSONResponse(body.model_dump(), status_code=200 if body.status == "ready" else 503)

    return app
