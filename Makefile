.DEFAULT_GOAL := help
UV ?= uv

PIP_AUDIT ?= pip-audit==2.10.1
CYCLONEDX ?= cyclonedx-bom==9.0.0
OTRF_DIR := data/datasets/otrf

.PHONY: help sync lint format typecheck unit adversarial test check-pins check-updates \
        fetch-data eval audit sbom test-integration ci hooks up down logs clean

help: ## Show targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-18s %s\n", $$1, $$2}'

sync: ## Install locked dependencies (incl. dev)
	$(UV) sync --frozen

lint: ## ruff lint + format check
	$(UV) run ruff check .
	$(UV) run ruff format --check .

format: ## Auto-format and auto-fix
	$(UV) run ruff format .
	$(UV) run ruff check --fix .

typecheck: ## mypy --strict on src, tests and scripts
	$(UV) run mypy src tests scripts

unit: ## Unit tests (offline; includes test_deploy_config)
	$(UV) run pytest tests/unit

adversarial: ## Threat-model tests (tests/adversarial)
	$(UV) run pytest tests/adversarial

test: lint typecheck unit adversarial ## Lint + types + unit + adversarial (CI job "test")

check-pins: ## Fail if any image or CI action is not pinned by digest / commit SHA (T10)
	$(UV) run python scripts/images.py check

check-updates: ## Show pinned images whose tag points to a newer digest (no pulls, no edits)
	$(UV) run python scripts/images.py updates

fetch-data: ## Download + verify (sha256) the OTRF evaluation datasets into data/datasets/otrf
	$(UV) run python scripts/fetch_otrf.py

eval: fetch-data ## Normalization metrics: parse rate AND OCSF mapping rate (full OTRF datasets)
	$(UV) run python scripts/normalization_report.py $(OTRF_DIR)

audit: ## Known-vulnerability scan of locked runtime dependencies (threat T10)
	$(UV) export --frozen --no-dev --no-emit-project --format requirements-txt -o .requirements.lock.txt
	$(UV) tool run $(PIP_AUDIT) -r .requirements.lock.txt --require-hashes --disable-pip --strict

sbom: ## CycloneDX SBOM of runtime dependencies -> sbom.cdx.json
	$(UV) export --frozen --no-dev --no-emit-project --format requirements-txt -o .requirements.lock.txt
	$(UV) tool run --from $(CYCLONEDX) cyclonedx-py requirements .requirements.lock.txt --output-format JSON -o sbom.cdx.json

test-integration: ## Smoke tests against the running compose stack
	HUNTAGENT_RUN_INTEGRATION=1 $(UV) run pytest -m integration

ci: ## LOCAL CI: same steps as .github/workflows/ci.yml, log in ci-logs/ (remote CI not connected)
	bash scripts/ci.sh

hooks: ## Install the git pre-commit hook (ruff + mypy + unit tests)
	git config core.hooksPath .githooks
	@echo "pre-commit hook active (.githooks/pre-commit). Bypassing it with --no-verify is forbidden."

up: ## Start the dev stack and wait until every service is healthy
	docker compose up -d --build --wait

down: ## Stop the dev stack (keeps volumes)
	docker compose down

logs: ## Follow logs
	docker compose logs -f

clean: ## Stop the dev stack and delete its volumes
	docker compose down -v
