#!/usr/bin/env bash
# Local CI — runs the same steps as .github/workflows/ci.yml (jobs: test, supply-chain, integration)
# and writes a log to ci-logs/ (git-ignored). The remote CI is NOT connected; this is the CI.
#
#   make ci            (Linux / WSL; needs uv and docker)
#
# Isolation: the integration step uses its own compose project ("huntagent-ci"), its own volumes and
# a throwaway env file with fresh random secrets. The developer's .env is never read. If the dev
# stack ("huntagent") is running it is stopped (data kept) and started again afterwards.
set -uo pipefail

cd "$(dirname "$0")/.."
mkdir -p ci-logs
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
SHA="$(git rev-parse --short=12 HEAD 2>/dev/null || echo nogit)"
DIRTY="$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
LOG="ci-logs/ci-${STAMP}-${SHA}$([ "$DIRTY" != "0" ] && echo -dirty).log"
FAILED=()
TMP="$(mktemp -d)"
DEV_WAS_RUNNING=0

log() { echo "$*" | tee -a "$LOG"; }

step() {  # step <name> <command...>
  local name="$1"; shift
  local start=$SECONDS
  log ""
  log "=== STEP ${name}: $*"
  if "$@" >>"$LOG" 2>&1; then
    log "=== STEP ${name}: PASS ($((SECONDS - start)) s)"
  else
    log "=== STEP ${name}: FAIL ($((SECONDS - start)) s) — see log above"
    FAILED+=("$name")
  fi
}

cleanup() {
  docker compose -p huntagent-ci down -v >>"$LOG" 2>&1 || true
  if [ "$DEV_WAS_RUNNING" = "1" ]; then
    docker compose -p huntagent start >>"$LOG" 2>&1 && log "dev stack 'huntagent' restarted"
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

{
  echo "HuntAgent local CI (remote CI not connected)"
  echo "date (UTC):  $(date -u +%FT%TZ)"
  echo "commit:      $(git rev-parse HEAD 2>/dev/null || echo none) ($(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo -))"
  echo "uncommitted: ${DIRTY} file(s)"
  echo "uv:          $(uv --version 2>/dev/null)"
  echo "docker:      $(docker --version 2>/dev/null)"
} | tee "$LOG"

# --- job: test ---------------------------------------------------------------------------------
step sync          uv sync --frozen
step lint          make lint
step typecheck     make typecheck
step unit          make unit
step adversarial   make adversarial
step check-pins    make check-pins
step eval          make eval

# --- job: supply-chain -------------------------------------------------------------------------
step lock-check    uv lock --check
step audit         make audit
step sbom          make sbom

# --- job: integration --------------------------------------------------------------------------
integration() {
  cp .env.example "$TMP/.env.example"
  uv run python -c "import sys; sys.path.insert(0, 'scripts'); import gen_env; from pathlib import Path; raise SystemExit(gen_env.main([], root=Path(sys.argv[1])))" "$TMP" || return 1
  if grep -E '^[^#]*CHANGE_ME' "$TMP/.env"; then echo "placeholder left in generated env"; return 1; fi
  set -a; . "$TMP/.env"; set +a
  export HUNTAGENT_ENV_FILE="$TMP/.env"
  if [ -n "$(docker compose -p huntagent ps -q --status running 2>/dev/null)" ]; then
    echo "dev stack 'huntagent' is running: stopping it (volumes kept) to free the ports"
    docker compose -p huntagent stop || return 1
    DEV_WAS_RUNNING=1
  fi
  docker compose -p huntagent-ci up -d --build --wait --wait-timeout 420 || {
    docker compose -p huntagent-ci logs --no-color --tail 50; return 1; }
  make test-integration
}
step integration   integration

log ""
if [ "${#FAILED[@]}" -eq 0 ]; then
  log "RESULT: PASS  (commit ${SHA}, log ${LOG})"
  RC=0
else
  log "RESULT: FAIL  steps: ${FAILED[*]}  (commit ${SHA}, log ${LOG})"
  RC=1
fi
cp "$LOG" ci-logs/latest.log
exit $RC
