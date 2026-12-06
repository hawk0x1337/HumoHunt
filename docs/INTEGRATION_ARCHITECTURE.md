# Integration Architecture

HumoHunt owns its collection, privacy, normalization and hunting contracts. Adapters translate typed, versioned inputs and outputs at the boundary. The core must operate with local inputs and local outputs when all external connectors are disabled. HAWK is an optional adapter with the same boundary as other SOC integrations.

| Boundary | Planned interfaces |
|---|---|
| Programmatic access | REST and Python SDK. Consider gRPC when measured latency, streaming or interoperability requirements justify it. |
| Event export | OCSF and NDJSON. Translate into Syslog/CEF at an adapter boundary and document lossy mappings. |
| Delivery | Webhooks and Kafka-compatible streaming through optional adapters. |
| Operations | Optional OpenTelemetry metrics export. Health stays available during exporter failure. |
| Threat intelligence | STIX/TAXII exchange through optional intelligence adapters. |
| SOC platforms | Splunk, Elastic Security, Microsoft Sentinel, Wazuh, QRadar, TheHive, MISP, OpenCTI, HAWK and custom SOC adapters share the same core contracts. |

Each public interface specifies schema version, supported compatibility window, error contract, resource limits, security boundary, delivery guarantees, deprecation notice and migration procedure. External transports define authentication and authorization, verified TLS where applicable, bounded retries with jitter, backpressure, idempotency scope, and handling for incompatible versions. Delivery guarantees apply at the documented acknowledgment boundary. Retries cannot silently advance checkpoints or discard evidence.

Core detection and hunting code must contain no vendor-specific routing or field assumptions. Verify a new adapter using contract fixtures and failure cases, including disabled mode, incompatible schema, exporter outage and slow consumer.
Phase 06 adds the EvidenceStore and DeliverySink boundaries with a local SQLite reference implementation. Existing external storage probes remain health-only.

The Phase 12 intelligence boundary accepts bounded local JSON or supported STIX pages from an explicitly configured source. Future TAXII, MISP and OpenCTI adapters own authentication, pagination, rate control and translation. SIEM, SOC and graph consumers receive attributed v1 enrichments under local sharing policy. The core does not fetch references, and no external transport or graph commit gates collection. [Intelligence architecture](THREAT_INTELLIGENCE_ARCHITECTURE.md)

The Phase 13 hunting boundary exposes typed Query v1 validation, capability discovery, plan inspection, paged evidence results and cooperative cancellation. Integrators provide trusted tenant/store bindings and explicitly select intelligence generations. The subsystem issues local read-only queries and reports independent source boundaries. [Hunting query architecture](HUNTING_QUERY_ARCHITECTURE.md)

Hypothesis v1 consumes caller-authorized Evidence v1 and bounded, qualified analytical attachments. It emits sanitized propositions, independent evidence and analytical references, and Query v1 requirements with coverage and lifecycle state. The planner can revalidate those requests and the investigation surface can link them to retained evidence. Hypothesis generation has no dependency on a live query service or external AI. [Hypothesis architecture](HYPOTHESIS_ENGINE_ARCHITECTURE.md)

Hunt Plan v1 accepts Hypothesis v1, a trusted authorization grant and Query v1 capabilities. Integrators supply source bindings and retain plan envelopes externally if needed. Structural validation establishes shape and budgets. Live revalidation checks canonical regeneration, current authorization and source freshness before any future execution. [Hunt plan handoff](HUNT_PLAN_SPECIFICATION.md)

Investigation is an optional component of the Standalone Threat Hunter deployment. A local adapter supplies the trusted tenant context, invokes bounded read-only execution, and applies the same authority when storing or exporting reports. The Lightweight Sensor continues to write through the existing storage contract. [Investigation architecture](AUTOMATED_INVESTIGATION_ARCHITECTURE.md)

Phase 17 adds deterministic comparison of the original hypothesis and competing explanations. The trusted adapter supplies live authorization, the authoritative Investigation Report v1 and independent reviewed discriminators. The comparison module remains separate from sensor collection. [Phase 17 architecture](COUNTER_HYPOTHESIS_ARCHITECTURE.md)
