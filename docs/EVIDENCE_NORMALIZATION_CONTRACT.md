# Evidence normalization contract

NormalizedEvent retains its existing identity, time evidence, source locator, and OCSF projection. The optional quality envelope is populated by the common finalizer for new events. It carries mapping version, source version, privacy mode, supported-schema validator outcome, timestamp fallback and clock-quality flags. It lives outside OCSF. Older serialized events may omit quality. Consumers that reject additional envelope fields need to update their reader.

The current evidence ID identifies the tenant, source type and exact input representation. Live collection normalizes a projected XML representation. Equivalent offline and live representations can therefore have different hashes or IDs. Record numbers are channel-local observations. A hash is not source authentication.

Batch and streaming share the same finalizer. Live uses one projected record at a time, retains the zoned Windows timestamp when available, and has no historical clock-offset estimate or global deduplication. Existing offline clock correction remains in place.
Phase 05.1 assigns evidence schema version 1 and mapping version 2. The optional JSON quality object adds fixed field_actions. Readers must tolerate omitted quality on older events and additive fields in supported schemas. Evidence IDs continue to use the original input-based algorithm. No storage migration has been implemented.

## Identity and replay

The evidence ID commits to tenant, normalized source type and SHA-256 of the framed input payload. NDJSON framing removes LF or CRLF before hashing. JSON formatting changes can change the ID. Live collection hashes a flattened XML projection. The original native XML and offline JSON are distinct representations. Preserve persisted IDs on deserialization and replay. Re-normalization of identical input with the same tenant and source type retains its ID even when mapping output changes. The contract does not make ID equality a guarantee of byte equality or independent observation uniqueness. A truncated digest has finite collision risk.

Source observation identity requires trustworthy host, channel, provider, log generation and record ID scope where available. The current model has no verified log generation. Missing or private components cannot be inferred. Delivery attempts have no persistent ID and can repeat the evidence ID. Batch and streaming detect exact payload duplicates within their own bounded run. Entity identities are distinct typed observations and never substitute for the evidence ID.

JSON uses Pydantic serialization with timezone-bearing timestamps. Replay should retain the serialized payload and ID. Same-model JSON round trips are tested. No canonical cross-language ordering or signing format is defined. Unknown quality schema versions are rejected, and legacy omission is accepted. Mapping version 2 remains the OCSF projection contract. Phase 05.2 changes evidence retention only. Keep compatibility tests for old payloads and require an explicit reader migration before adopting a breaking version.

## Phase 05.3 supported wire contract

The supported evidence schema is v1, encoded as UTF-8 JSON from NormalizedEvent. The quality envelope for new producer records uses mapping version 3. Mapping v2 and missing legacy quality remain readable. Unknown quality schema versions are rejected. Additive optional fields may be ignored by v1 readers. A breaking change requires a new version, a migration procedure, and compatibility fixtures before release. Preserve the original serialized record and evidence ID during replay. Reprocessing may produce different mapping or quality while retaining the original input-based evidence ID.

The field_availability map has at most 40 entries and keys up to 64 characters. Producers emit only fixed names from the applicable source/event list. Missing means absent from the input representation, unknown includes unclassified placeholders or unlisted fields, and unsupported denotes a field with no role in the mapping. Privacy decisions take precedence over inferred representation status. Redacted and removed states contain no original values. Field actions are limited to 80 keys and 32 characters per action. Flags are limited to 16 values of up to 64 characters. Ingress framing, live XML size and streaming state budgets remain separate limits.

For mapped evidence, ocsf contains a projection validated by the local OCSF subset. For unmapped evidence, mapping is unmapped_event_type and ocsf is null. The chronological ordering contract is input order. Event time uses UTC, with precision limited by the existing Python microsecond representation and millisecond OCSF time. A valid source timestamp can still have uncertain clock quality.

The [model-derived schema](evidence_v1/schema.json) and the [mapped](evidence_v1/mapped.json), [unmapped](evidence_v1/unmapped.json), [privacy-restricted](evidence_v1/privacy_restricted.json) and [legacy](evidence_v1/legacy.json) fixtures can be consumed without Windows, storage drivers or HAWK.
