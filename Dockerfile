# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Deterministic dependency builder using pinned uv 0.13.7 + Python 3.12
# ==============================================================================
FROM ghcr.io/astral-sh/uv:0.13.7-python3.12-bookworm-slim AS builder

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
COPY examples ./examples
COPY evals ./evals

ARG INSTALL_EXTRAS=""
RUN uv sync --frozen --no-dev ${INSTALL_EXTRAS}

# ==============================================================================
# Stage 2: Hardened non-root minimal runtime (UID 10001, read-only rootfs ready)
# ==============================================================================
FROM python:3.12-slim-bookworm AS runtime

RUN groupadd --gid 10001 lexgraph \
    && useradd --uid 10001 --gid 10001 --home-dir /tmp --no-create-home --shell /sbin/nologin lexgraph

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    TMPDIR=/tmp \
    PATH="/app/.venv/bin:/usr/local/bin:/usr/bin:/bin"

COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --from=builder --chown=10001:10001 /app/src /app/src
COPY --from=builder --chown=10001:10001 /app/examples /app/examples
COPY --from=builder --chown=10001:10001 /app/evals /app/evals

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; resp = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3); assert resp.status == 200"]

# Exec-form PID 1 entrypoint ensures clean SIGTERM delivery and 30s graceful drain
CMD ["uvicorn", "lexgraph_lah.main:app", "--host", "0.0.0.0", "--port", "8000", "--timeout-graceful-shutdown", "30"]
