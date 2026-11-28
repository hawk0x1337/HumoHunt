.DEFAULT_GOAL := help
UV ?= uv

PIP_AUDIT ?= pip-audit==2.10.1
CYCLONEDX ?= cyclonedx-bom==9.0.0

.PHONY: help sync lint format typecheck unit adversarial test audit sbom test-integration up down logs clean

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

typecheck: ## mypy --strict on src and tests
	$(UV) run mypy src tests

unit: ## Offline tests (unit + adversarial)
	$(UV) run pytest -m "not integration"

adversarial: ## Threat-model tests only (tests/adversarial)
	$(UV) run pytest tests/adversarial

test: lint typecheck unit ## Lint + types + offline tests (CI gate)

audit: ## Known-vulnerability scan of locked runtime dependencies (threat T10)
	$(UV) export --frozen --no-dev --no-emit-project --format requirements-txt -o .requirements.lock.txt
	$(UV) tool run $(PIP_AUDIT) -r .requirements.lock.txt --require-hashes --disable-pip --strict

sbom: ## CycloneDX SBOM of runtime dependencies -> sbom.cdx.json
	$(UV) export --frozen --no-dev --no-emit-project --format requirements-txt -o .requirements.lock.txt
	$(UV) tool run --from $(CYCLONEDX) cyclonedx-py requirements .requirements.lock.txt --output-format JSON -o sbom.cdx.json

test-integration: ## Smoke tests against the running compose stack
	HUNTAGENT_RUN_INTEGRATION=1 $(UV) run pytest -m integration

up: ## Start the stack and wait until every service is healthy
	docker compose up -d --build --wait

down: ## Stop the stack (keeps volumes)
	docker compose down

logs: ## Follow logs
	docker compose logs -f

clean: ## Stop the stack and delete volumes
	docker compose down -v
