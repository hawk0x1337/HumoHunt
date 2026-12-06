# Live Processing Contract

One foreground process owns one channel and one checkpoint. Run from the project environment with an existing private state directory. Example:

    python -m humohunt.sensor capabilities --channel Security
    python -m humohunt.sensor validate-config --channel Security --state-dir .sensor-state
    python -m humohunt.sensor collect --channel Security --state-dir .sensor-state

The source exposes one event at a time with synchronous backpressure and no application-side pending queue. Output follows subscription delivery order. Event time comes from a valid zoned Windows SystemTime, with ingest-time fallback. Late data retains its event time. There is no cross-event correction. Provenance lives outside OCSF. Record IDs are local to the channel and log generation.

A successful sink return acknowledges the record, including metadata-only rejections. Bookmark bytes are flushed and atomically replaced after acknowledgement. A crash between sink acknowledgement and checkpoint may replay a record. Stdout flush only acknowledges handoff to the OS stream. End-to-end durable delivery requires a durable consumer. Use one writer per checkpoint on a local filesystem. No checkpoint starts at the live tail and increments possible-gap accounting. An invalid or stale position requires operator review. Log wrap and clearing may make replay impossible. The collector provides neither cross-restart deduplication nor verified log-generation tracking.

Phase 04.1 adds count-based checkpoint batching. With --checkpoint-every N, up to N acknowledged records can replay if a process stops after the threshold acknowledgment and before atomic replacement. Normal source completion and cooperative cancellation flush the pending bookmark. KeyboardInterrupt, sink errors and checkpoint write errors can leave pending acknowledgments for replay. A quiet source can retain pending acknowledgments indefinitely until another batch fills or the source exits normally. A stdout flush is an acknowledgment of OS handoff. There is no enforced consumer execution deadline.
Multi-channel collection retains per-source replay and checkpoint state. Shared sink failure stops the supervisor cooperatively. Output interleaves by sink acquisition order.
Phase 04.3 flushes previous successful acknowledgments on cooperative stop at the sink boundary. The two-second observation deadline reports incomplete shutdown and retains ownership of pending workers.
