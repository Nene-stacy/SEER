
# Build the agent binaries that the server hands out to machines it monitors.
# Alpine is enough: the agent imports only the standard library and is built
# with CGO off, so the output is static and carries no system dependencies.
FROM golang:1.24-alpine AS agent-build

# install.sh and install.ps1 download the binary matching the target machine's
# system and architecture, so dropping one here means the agent cannot install
# on that kind of machine. The same source builds the Linux and Windows agents.
ARG AGENT_ARCHES="amd64 arm64"

WORKDIR /src
COPY agent/ ./
RUN for arch in ${AGENT_ARCHES}; do \
         CGO_ENABLED=0 GOOS=linux GOARCH=$arch \
         go build -trimpath -ldflags="-s -w" -o /dist/seer-agent-linux-$arch . && \
         CGO_ENABLED=0 GOOS=windows GOARCH=$arch \
         go build -trimpath -ldflags="-s -w" -o /dist/seer-agent-windows-$arch . ; \
       done

FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Nmap, so SEER's network scans use it for service and version
# identification. It is optional — SEER falls back to reading banners when
# it is absent — but bundling it makes the deeper identification the
# default. (OWASP ZAP is reached over its API, not bundled: point
# SEER_ZAP_URL at a running ZAP to add active scanning through it.)
RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/*

# Install the pinned dependencies.
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

# The SSH client, for credentialed host scanning (reading a host's installed
# packages over SSH). Installed in its own step AFTER the Python packages so a
# change here never invalidates the cached pip layer above — a rebuild adds
# only this small layer instead of re-downloading every Python dependency.
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client sshpass \
    && rm -rf /var/lib/apt/lists/*

# JavaScript-rendering crawler for single-page apps (optional). Playwright and
# a headless Chromium let SEER see links, forms and API calls that only appear
# after a page's JavaScript runs. Both steps are NON-FATAL: if they fail (no
# network, unsupported platform), the image still builds and SEER falls back to
# the plain HTML crawl — JavaScript sites just won't be rendered. Separate
# layers keep them from invalidating the cached dependency layers above.
RUN python -m pip install --no-cache-dir playwright==1.65.2 || \
    echo "playwright not installed; JS crawling disabled"
RUN (apt-get update \
     && apt-get install -y --no-install-recommends chromium \
     && rm -rf /var/lib/apt/lists/*) \
    || echo "chromium not installed; JS crawling disabled"

# Copy only application files and database migrations.
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./alembic.ini

# The agent installers and the programs they download from this server.
COPY agent/install.sh ./agent/install.sh
COPY agent/install.ps1 ./agent/install.ps1
# The older stand-alone Windows inventory script, for machines set up with
# Fluent Bit before the Windows agent existed.
COPY agent/windows-inventory.ps1 ./agent/windows-inventory.ps1
COPY --from=agent-build /dist ./agent/dist

# Run the application as a non-root user.
RUN addgroup --system seer \
    && adduser --system --ingroup seer seer

# Where SEER keeps the secrets it generates on first start (a volume is
# mounted here; see the "secrets" service in compose.yaml). Created here and
# owned by seer, so a new volume starts out writable by SEER and by no one
# else. Traversable by others, because the database reads its password here.
RUN mkdir -p /run/seer-secrets \
    && chown seer:seer /run/seer-secrets \
    && chmod 755 /run/seer-secrets

USER seer

EXPOSE 8000

# Keep one worker because scheduled detection is currently in-process.
# One worker by default. SEER_API_WORKERS raises it, and the rate limiter
# reads the same setting so its counter is shared when it has to be.
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers ${SEER_API_WORKERS:-1}"]
