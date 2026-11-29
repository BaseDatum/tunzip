# syntax=docker/dockerfile:1.7
# Build context MUST be the repository root so optional root install.sh / install.ps1 are visible:
#   docker build -f deploy/site/Dockerfile -t ghcr.io/basedatum/tunzip-site:local .

FROM oven/bun:1-slim AS builder

# DejaVu fonts ensure deterministic SVG -> PNG rendering for og.png in Linux containers.
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src/site

# Install dependencies first for Docker layer caching.
COPY site/package.json site/bun.lock* ./
RUN bun install --frozen-lockfile || bun install

# Copy optional root install scripts (README.md guarantees COPY succeeds even before install.* exist).
COPY README.md install.sh* install.ps1* /src/

# Copy site sources and build static output (also generates og.png and copies install.sh / install.ps1).
COPY site/ /src/site/
RUN bun run build

FROM caddy:2.9-alpine AS runtime

COPY --chown=10001:10001 deploy/site/Caddyfile /etc/caddy/Caddyfile
COPY --from=builder --chown=10001:10001 /src/site/dist /srv/site

EXPOSE 8080
USER 10001:10001

CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
