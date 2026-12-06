# Storage Retention Policy

Retention is explicit through EvidenceStore.expire. It removes at most 128 eligible rows per call using an event-time cutoff. Eligibility requires at least one registered consumer and committed acknowledgment by every registered consumer. An attempted or failed delivery never changes retention eligibility. Register required consumers before running retention. A newly registered consumer can receive only evidence still retained. No ordinary cleanup evicts pending data automatically. SQLite reuses pages after deletion without automatically shrinking the file.

Acknowledged evidence remains available for investigation until policy execution. Rejection/quarantine diagnostics have no automatic retention in format v1 and consume the same main-file budget. Their record contains only fixed status, reason and local commit time. No automatic purging or export of untrusted bytes is implemented.

The spool stores sanitized evidence in plaintext. Deploy on an approved encrypted volume when required and keep keys under the platform's authorized key management. No storage-level encryption has been verified. Existing privacy settings apply before local persistence and HUMO-001 remains a residual STANDARD risk.
A new consumer receives the retained history. unregister_empty permits deliberate removal only after the evidence table is empty. It cannot remove delivery obligations for retained records.
