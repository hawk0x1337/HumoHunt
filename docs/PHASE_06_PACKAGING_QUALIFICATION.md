# Phase 06.3 packaging qualification

## Root cause

The three external drivers are unconditional requirements in both pyproject.toml and the root package entry of uv.lock. The SQLite, evidence and normalization paths do not depend on these packages at runtime. storage.health loads a driver only when its corresponding external connectivity probe executes and raises a sanitized OptionalStorageDriverError if the driver is absent. Runtime isolation does not make the package installation lightweight.

The previous authorized diagnostics used uv 0.12.7 with the directly runnable portable Python and a fresh project-local venv. Both failed at uv's interpreter query:

```powershell
uv lock --check --offline --cache-dir .phase061-uv-cache --python .phase061-install/Scripts/python.exe
```

The exact diagnostic was Failed to query Python interpreter, caused by Windows access denied (os error 5). The layer issuing the denial is unconfirmed. The isolated offline installation could not resolve hatchling>=1.25, and the configured trusted index returned No matching distribution found for hatchling>=1.25. No authorized alternate source or functioning uv interpreter route was established. These same blocked commands were not repeated. No production or storage code changed.

## Current supported installation

On a host where the locked packages and Hatchling are available and uv can execute Python, the existing distribution is installed by:

```powershell
uv sync --locked --no-dev
uv run --locked --no-dev python -m huntagent.sensor --help
```

This is the current full dependency set and includes all three drivers. This environment has an existing development environment for regression testing. It does not establish a fresh core install.

## Proposed metadata changes, unapplied

Remove clickhouse-connect>=0.8,<1, neo4j>=5.20,<6 and psycopg[binary]>=3.2,<4 from project.dependencies. Keep every other core requirement and the Hatchling build backend. Add:

```toml
[project.optional-dependencies]
clickhouse = ["clickhouse-connect>=0.8,<1"]
neo4j = ["neo4j>=5.20,<6"]
postgres = ["psycopg[binary]>=3.2,<4"]
enterprise = ["clickhouse-connect>=0.8,<1", "neo4j>=5.20,<6", "psycopg[binary]>=3.2,<4"]
```

Keep the three constraints in the dev group so existing development and integration workflows can retain their dependencies with uv sync. Select --extra enterprise in both Dockerfile dependency-install steps so the existing readiness probes retain driver availability in the API image. Regenerate uv.lock with uv. The dependency declaration, container and lock changes ship together to preserve the frozen build contract. None of these proposed metadata changes was applied.

## PowerShell verification on an authorized packaging host

Use an approved Python 3.12 interpreter and available wheels from the existing trusted index or an approved internal wheelhouse. Supplying missing packages, changing the configured index, or resolving policy-based execution denial requires the applicable organization authorization. The following commands do not depend on elevated access. Stop on the first nonzero exit before publishing any revised metadata or lock.

```powershell
$python = 'C:/approved/python312/python.exe'
& $python -I -c "import sys; print(sys.executable)"
uv lock --check --offline --python $python

# Apply the proposed metadata and container changes together after preflight.
uv lock --python $python
uv lock --check --python $python
uv build --wheel --out-dir .phase063-dist --python $python

$env:UV_PROJECT_ENVIRONMENT = '.phase063-core-clean'
uv sync --locked --no-dev --no-editable --python $python
$core = Join-Path $env:UV_PROJECT_ENVIRONMENT 'Scripts/python.exe'
& $core -I -c "from importlib.util import find_spec; assert all(find_spec(m) is None for m in ('clickhouse_connect','neo4j','psycopg'))"
& $core -I -m huntagent.sensor --help
& $core -I -m huntagent.storage --help

$env:UV_PROJECT_ENVIRONMENT = '.phase063-enterprise-clean'
uv sync --locked --no-dev --no-editable --extra enterprise --python $python
$enterprise = Join-Path $env:UV_PROJECT_ENVIRONMENT 'Scripts/python.exe'
& $enterprise -I -c "import clickhouse_connect, neo4j, psycopg"
Remove-Item Env:UV_PROJECT_ENVIRONMENT
```

Inspect the built wheel METADATA requirements. The driver entries must each have an extra marker and must never appear unconditionally. Test offline normalization from synthetic NDJSON, serialize the result and round-trip it through the SQLite spool with the clean core interpreter. Request an unavailable adapter explicitly and verify the sanitized error. In separate environments test individual extras with --extra clickhouse, --extra postgres and --extra neo4j. Native delivery, handle lifecycle, real external storage, hard-quota qualification and HUMO-001 remain production release gates.

## Acceptance

| Criteria | State |
|---|---|
| 1 | Open. Drivers still required by default metadata. |
| 2–4 | Open. Build, revised lock and minimal install cannot be verified with the current interpreter/index restrictions. |
| 5 | Core runtime paths exercised through available regressions only. Clean install qualification stays open. |
| 6 | Existing optional-driver failure boundary tested. Actual clean extra installs remain unverified. |
| 7 | See validation results below. |
| 8 | Production gates preserved. |

Phase 06 PARTIAL. Engineering readiness for Phase 07 NOT READY. Production NOT READY. Phase 07 has not started.
Validation: deferred driver failure test passed. Full available suite: 269 passed, 0 failed, 0 skipped and 4 deselected. Ruff lint, Ruff format and mypy passed. Interpreter module discovery confirmed Hatchling is absent.

## Final recovery attempt after the HumoHunt rename

PowerShell returned CommandNotFoundException for direct execution of the supplied AppData Python path, and Test-Path on the parent AppData/Roaming/uv/python returned Access is denied. uv lock --check --offline --cache-dir .phase061-uv-cache --python with that absolute interpreter returned Failed to query Python interpreter, Windows error 5. The server did not establish whether the inaccessible executable exists beyond that boundary. The sandbox approval category is disabled for this session.

The accessible project tooling Python 3.12.14 successfully created .phase06-final-packaging with python -m venv --without-pip. The new environment started successfully. Installation attempted through the existing package source using python -m pip --python .phase06-final-packaging/Scripts/python.exe install --no-cache-dir --disable-pip-version-check --timeout 5 --retries 0 "hatchling>=1.25" build. It exited 1 with No matching distribution found for hatchling>=1.25. No dependency source was changed.

Use humohunt in the module and launcher commands above when repeating verification. The wheel, lock regeneration and installation stages require a session with access to an approved Python interpreter that uv can query and a trusted source providing Hatchling and build. The proposed extras and container build changes still need to ship with the regenerated lock. No dependency or storage changes were applied.
Final recovery validation: 20 targeted tests and 271 full available tests passed, with 0 failed, 0 skipped and 4 known-blocked tests deselected in the full run. Ruff lint/format, mypy and renamed sensor/storage CLI smoke checks passed.
