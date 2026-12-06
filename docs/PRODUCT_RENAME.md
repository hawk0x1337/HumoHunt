# HumoHunt product rename

HumoHunt — Autonomous Threat Hunting Engine. Developed by Humo Security.

The workspace project directory is HumoHunt. Python imports and distribution use humohunt. The primary API command is humohunt, with humohunt-api also available. The foreground sensor and spool use python -m humohunt.sensor and python -m humohunt.storage. Reinstall launchers after a successful package build. Existing virtual environments, scripts with absolute paths and IDE workspace settings may still reference the old location. Use a fresh environment where a previously generated launcher is bound to the old path.

## Compatibility

- Python configuration and privacy accept the previous HUNTAGENT_ prefix. HUMOHUNT_ takes precedence within the same source, and process environment still takes precedence over .env. Migrate Compose interpolation variables and CI secrets to HUMOHUNT_ before running updated deployment tooling. The local .env key names were migrated without changing secret values.
- Existing ClickHouse and PostgreSQL schema/principal names remain huntagent. They are external identifiers. Change them only as part of an independently authorized database migration.
- New Compose projects default to humohunt and use the humohunt/api:dev image. The local .env preserves the prior Compose project namespace. Existing installations elsewhere can use COMPOSE_PROJECT_NAME=huntagent or docker compose -p huntagent. Use the original project name to retain existing Compose volume resolution. No containers or volumes were moved here.
- Preserve existing state directories and SQLite/spool paths. Evidence IDs, hash inputs, evidence schema v1, mapping v3, checkpoint filenames, spool instance IDs and database format identifiers are outside the rename. Replay and restart tests use the same persisted formats. Python import consumers must migrate to humohunt.
- Historical phase reports, saved benchmark output and recovery/generated artifacts may retain their original names. They are not sources for current installation commands or qualification results.

The lockfile edit substitutes only the editable root package name. Parsed-before/after equality of all other fields was checked at edit time, including dependency constraints, versions and hashes. Native uv lock verification is blocked at interpreter discovery with Windows error 5. Wheel creation and a clean install remain unverified because Hatchling is unavailable in the approved environment. The rename does not close the Phase 06 lightweight packaging gate.
