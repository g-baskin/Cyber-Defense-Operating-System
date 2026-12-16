# CDOS synthetic evaluation image (ENG-025B). Not a supported deployment.
# Base images are pinned by digest; versions, origins and licenses are recorded in
# docs/DEPENDENCY-BASELINE.md. No secrets are copied; credentials arrive as runtime env only.

# --- web workspace build (dev dependencies stay in this stage) ---------------------------
FROM node:22.17.0-bookworm-slim@sha256:b04ce4ae4e95b522112c2e5c52f781471a5cbc3b594527bcddedee9bc48c03a0 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# --- uv binary only ---------------------------------------------------------------------
FROM astral/uv:0.13.15@sha256:9e1afff0fa28872489c48436636abdb8b81f1a7cb4ad2052e73cb28b834f0027 AS uv

# --- Python environment from uv.lock (frozen, no dev group) ------------------------------
FROM python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never \
    UV_PYTHON=/usr/local/bin/python3.13 \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/app/.venv
WORKDIR /app
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
# Packaged OCSF schema subset (force-included into the wheel by pyproject.toml).
COPY schemas/ocsf ./schemas/ocsf
RUN uv sync --frozen --no-dev --no-editable

# --- runtime ----------------------------------------------------------------------------
FROM python:3.13.18-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/app/.venv/bin:$PATH \
    CDOS_WEB_DIST_DIR=/app/web/dist

# The app runs from /app/.venv; the base image's system pip (and its vendored packages) is unused
# and carried scanner findings (docs/assurance/VULNERABILITY-TRIAGE.md R-2).
RUN python -m pip uninstall --yes --no-input pip \
    && rm -rf /usr/local/lib/python3.13/ensurepip/_bundled

RUN groupadd --system --gid 10001 cdos \
    && useradd --system --uid 10001 --gid cdos --no-create-home --shell /usr/sbin/nologin cdos

WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY --from=web /web/dist /app/web/dist

USER 10001:10001
EXPOSE 8080
# Readiness: 200 only when identity, audit and the database probe are all available.
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health/ready', timeout=2)"]
CMD ["python", "-m", "cdos.api.serve"]
