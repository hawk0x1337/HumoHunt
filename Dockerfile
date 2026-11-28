# syntax=docker/dockerfile:1
# HuntAgent API image: dependencies resolved from uv.lock, non-root, no build tools at runtime.

FROM python:3.12-slim-bookworm AS builder
# Keep in sync with the uv version that wrote uv.lock (CI and developers).
COPY --from=ghcr.io/astral-sh/uv:0.12.7 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app

# 1) dependencies only (cached layer)
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# 2) the project itself
COPY README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.12-slim-bookworm AS runtime
RUN groupadd --system --gid 10001 hunt \
 && useradd --system --uid 10001 --gid hunt --no-create-home --shell /usr/sbin/nologin hunt
# Code stays root-owned: the runtime user cannot modify the application even without a read-only FS.
COPY --from=builder /app/.venv /app/.venv
# Fail-closed default; local compose overrides it via .env (HUNTAGENT_ENV=development).
ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    HUNTAGENT_ENV=production
USER hunt
EXPOSE 8000
CMD ["huntagent-api", "--host", "0.0.0.0", "--port", "8000"]
