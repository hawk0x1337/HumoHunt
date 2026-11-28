"""
OpenTelemetry tracing setup.

When an OTLP endpoint is configured, spans are exported over OTLP/HTTP to the collector;
otherwise a tracer provider without exporters is installed so instrumentation code
works unchanged (spans are created and dropped).
"""

from __future__ import annotations

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import SERVICE_NAME, SERVICE_VERSION, Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from huntagent import __version__

_configured = False


def configure_tracing(service_name: str, otlp_endpoint: str | None) -> TracerProvider:
    """Installs the global tracer provider. Safe to call more than once (first call wins)."""
    global _configured  # noqa: PLW0603 - process-wide one-time initialisation
    current = trace.get_tracer_provider()
    if _configured and isinstance(current, TracerProvider):
        return current

    provider = TracerProvider(
        resource=Resource.create({SERVICE_NAME: service_name, SERVICE_VERSION: __version__})
    )
    if otlp_endpoint:
        exporter = OTLPSpanExporter(endpoint=f"{otlp_endpoint.rstrip('/')}/v1/traces")
        provider.add_span_processor(BatchSpanProcessor(exporter))
    trace.set_tracer_provider(provider)
    _configured = True
    return provider


def get_tracer(name: str) -> trace.Tracer:
    return trace.get_tracer(name)
