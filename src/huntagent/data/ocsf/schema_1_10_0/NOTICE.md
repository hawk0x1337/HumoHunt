# OCSF schema 1.10.0 (vendored excerpts)

Source: https://schema.ocsf.io/1.10.0/api — fetched 2026-11-28 with `?profiles=` (no profiles),
files saved unmodified as returned by the API:

- classes: `process_activity` (1007), `file_activity` (1001), `event_log_actvity` (1008 — the
  spelling is OCSF's own), `authentication` (3002), `network_activity` (4001), `dns_activity` (4003)
- objects: `metadata`, `process`, `file`, `fingerprint`, `user`, `device`, `actor`,
  `network_endpoint`
- with the `host` profile applied (`?profiles=host`, files `*__host.json`): `network_activity`,
  `dns_activity`, `authentication` — in OCSF these classes get `device`/`actor` only from that
  profile, so events declare `metadata.profiles = ["host"]`

The Open Cybersecurity Schema Framework is licensed under the Apache License 2.0
(https://github.com/ocsf/ocsf-schema). These files are used to validate HuntAgent's normalized
events in tests and at runtime; they are not modified.
