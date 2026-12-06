# Data quality model

Quality is a set of independent attributes and fixed reason codes. There is no threat score. Schema validation indicates whether an OCSF projection passed the vendored subset validator. Semantic errors on IP and port fields omit those fields and retain the event with a reason code. Missing or unsupported direction is explicit. Unsupported 4688 versions are retained as unmapped evidence. Existing quarantine handles malformed input and invalid OCSF projections.

Time evidence and time basis remain authoritative for fallback and correction. The quality clock flag distinguishes a direct zoned source basis from other time bases. Even direct source time does not establish clock synchronization. The envelope records privacy mode; field-level absence attribution and cross-source audit visibility remain unresolved.
Phase 05.1 records fixed field labels with observed removal, redaction or invalid-input dispositions. Unknown or unaffected fields have no entry. Attribution does not retain input values.
Phase 05.2 masks an unknown STRICT channel and retains it as generic unmapped evidence. A STRICT Security 4688 whose sole schema failure follows removal of process context emits unmapped evidence with projection_unavailable_after_privacy.
