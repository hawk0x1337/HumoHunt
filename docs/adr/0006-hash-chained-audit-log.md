# ADR-0006: Append-only, hash-chained audit log

- Status: Accepted (2026-11-28)

## Context
Every agent step (query, data reference, model output, reasoning, decision) must be provable
after the fact and tamper-evident.

## Decision
- Postgres table `audit_log` with columns: `seq` (bigserial), `ts`, `tenant_id`, `hunt_id`,
  `actor` (agent/user), `action`, `payload` (JSONB, references evidence IDs instead of copying
  raw data), `prev_hash`, `entry_hash`, `hmac`.
- `entry_hash = SHA-256(canonical_json(entry without hashes) || prev_hash)`; `hmac` is
  HMAC-SHA256 over `entry_hash` with the platform secret, so recomputing the chain without the key
  is detectable.
- Append-only enforcement in the database: the application role has `INSERT` and `SELECT` only;
  a trigger rejects `UPDATE`/`DELETE`/`TRUNCATE`.
- Writes are serialized per chain (per tenant) to keep `prev_hash` linear.
- `huntagent audit verify` re-walks the chain and reports the first broken link.
- Optional periodic anchoring of the head hash to external storage (WORM bucket) — later phase.

## Consequences
- Write throughput is bounded by serialization per tenant; acceptable for agent-step volume.
- A DBA with superuser rights can still rewrite history; the HMAC plus external anchoring is the
  mitigation.
