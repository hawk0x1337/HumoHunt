"""Entrypoint: ``python -m humohunt.api`` (or the ``humohunt-api`` script)."""

from __future__ import annotations

import argparse
import sys

import uvicorn

from humohunt.api.app import create_app
from humohunt.core.config import get_settings
from humohunt.core.errors import ConfigurationError
from humohunt.core.logging import configure_logging, get_logger
from humohunt.core.telemetry import configure_tracing


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HumoHunt API server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    try:
        settings = get_settings()
    except ConfigurationError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)  # noqa: T201
        return 2

    configure_logging(settings.log_level, json=settings.log_json)
    configure_tracing(settings.service_name, settings.otel_exporter_endpoint)
    get_logger(__name__).info("api_starting", host=args.host, port=args.port, env=settings.env)

    uvicorn.run(
        create_app(settings),
        host=args.host,
        port=args.port,
        log_config=None,
        server_header=False,
        proxy_headers=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
