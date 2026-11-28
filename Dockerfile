# HuntAgent API image: dependencies resolved from uv.lock, non-root, no build tools at runtime.

# tag: python:3.12-slim-bookworm
FROM python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS builder
# Keep in sync with the uv version that wrote uv.lock (CI and developers).
# tag: ghcr.io/astral-sh/uv:0.12.7
COPY --from=ghcr.io/astral-sh/uv@sha256:95f2aa1fe59274951cfe9b0cbc7972e879ff1004bc8945d130a32eb0dbd85945 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app

# 1) dependencies only (cached layer)
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

# 2) the project itself
COPY README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

# tag: python:3.12-slim-bookworm
FROM python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime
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
