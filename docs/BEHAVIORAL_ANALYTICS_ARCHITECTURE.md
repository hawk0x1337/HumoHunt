# Behavioral Analytics Architecture

The offline analyzer consumes normalized Evidence v1 with a qualified mapping v3 projection and an independent caller-established tenant, opaque asset, and boot scope. It imports no Windows collector, database, vendor connector or AI service. Phase 07 detection remains independent. A caller can run both engines over the same stream.

Each accepted observation yields a typed event result. The analyzer keeps one single-owner state per scoped feature, no raw telemetry, no background worker and no durable reference store. A scope contains at most seven feature states. Each feature retains a bounded count ring, at most two frequency maps capped by configuration, and four initial evidence IDs for its current window. The duplicate ledger contains scoped opaque evidence IDs, capped by max_seen. Default limits are 256 scopes and 32,768 keys, with hard config ceilings of 1,024 scopes and 65,536 keys. Defaults for category count and reference windows are 16 and five, with hard ceilings of 32 and 12.

Time moves in ordered, UTC event-time input with event-time tumbling windows. Global regression is rejected as late, even if the event belongs to another scope. Equal timestamps follow input order. The engine rejects time fallback, explicitly uncertain or unzoned time and observations after ingestion time. It uses no historic reorder buffer. Scope and duplicate entries expire after the configured reference horizon plus one window. Active-scope saturation rejects new scopes without disturbing their peers. Duplicate-ledger saturation rejects input and invalidates aggregate state so comparisons must warm up again. Category saturation reports incomplete categorical visibility and suppresses use of the affected category map as a reference. Counters report saturation and timed expiration separately.

Baseline observations are strictly previous consecutive nonempty windows. No empty window is interpreted as zero observed activity. The rate is count divided by the full configured window duration, including on threshold crossing, so it represents a lower-bound observed density. Median and median absolute deviation are computed on three or more completed-window counts. A deviation appears once per scope, feature and window when count reaches max(min_burst, median + max(3, 3*MAD)). A previously alerted window clears the next reference. Below-threshold observations can still contaminate this observational reference. No recent observation is treated as a trustworthy historical baseline.

Reset clears the watermark, duplicate ledger, counters and reference state. Replay must use equivalent ordered inputs, scopes and config for identical output. New arrivals with incomplete input coverage can change which observations cross thresholds. Caller controls replay, pacing and any durable acknowledgments.

```python
from humohunt.behavior.engine import Analyzer, Scope

analyzer = Analyzer()
scope = Scope("approved-asset-id", "approved-boot-id")
for event in normalized_events:
    result = analyzer.ingest(event, scope)
    for feature in result.features:
        if feature.finding is not None:
            consume(feature.finding)
```

CLI: python -m humohunt.behavior evidence.ndjson --asset approved-asset-id --boot approved-boot-id. Use a single trusted scope per input file. Mixed scopes require the typed API. The CLI reads no more than 1 MiB per record and writes evaluation JSON lines.
