# syntax=docker/dockerfile:1

# Verified registry index digests (Docker Hub, 2026-12-17):
#   node:22-bookworm-slim  sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
#     linux/amd64 config NODE_VERSION=22.24.0
#   oven/bun:1.4.5-alpine  sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b
#     org.opencontainers.image.version=1.4.5-alpine  revision=a7733435cf40429e3b35c36072769df2052b80f1
#     official Bun 1.4.5 image on Alpine 3.24.4; musl runtime.
# Debian bookworm/trixie Bun slim images currently fail the HIGH/CRITICAL image gate
# with unfixed findings. Alpine 3.24 remains a maintained stable branch.
# Bun >= 1.4.5 is required for native outbound HTTP/3 via node:quic.

# ==============================================================================
# Stage 1: Build Web Dashboard & Serverfull Bundle (Runs natively on host platform)
# ==============================================================================
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070 AS builder
WORKDIR /app

# Copy dependency manifests and configuration first for optimal Docker layer caching
COPY package.json package-lock.json .npmrc* ./
COPY web/package.json web/package-lock.json web/.npmrc ./web/

# Install dependencies deterministically without running lifecycle scripts early
RUN npm ci --ignore-scripts && npm --prefix web ci --ignore-scripts --legacy-peer-deps

# Copy full source tree
COPY . .

# Build Web UI (Vite) and bundle single-file serverfull runtime executable
RUN npm run build:serverfull

# ==============================================================================
# Stage 2: Production Runtime with Bun 1.4.5 (native HTTP/3)
# ==============================================================================
FROM oven/bun:1.4.5-alpine@sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b AS runner

LABEL maintainer="Hugo Koo <hokdung@outlook.com>" \
      org.opencontainers.image.title="DNS Worker" \
      org.opencontainers.image.description="Privacy-first DNS & DoH Resolver with modern Web Dashboard, powered by Bun 1.4.5" \
      org.opencontainers.image.url="https://github.com/Oppidi/DNS-Worker" \
      org.opencontainers.image.source="https://github.com/Oppidi/DNS-Worker" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

WORKDIR /app

# Install ca-certificates for DoH upstream TLS verification. Healthchecks use Bun, not curl.
# Alpine ships nologin at /sbin/nologin.
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates && \
    printf '%s\n' 'dns-worker:x:10001:10001:DNS Worker:/tmp:/sbin/nologin' >> /etc/passwd && \
    printf '%s\n' 'dns-worker:x:10001:' >> /etc/group

# Local-first hardened defaults: HTTP :10080 only. Compose still sets these explicitly.
ENV NODE_ENV=production \
    HOME=/tmp \
    XDG_CONFIG_HOME=/tmp/.config \
    XDG_DATA_HOME=/tmp/.local/share \
    DNS_WORKER_CONTAINER=true \
    SERVERFULL_HOST=0.0.0.0 \
    SERVERFULL_HTTP_PORT=10080 \
    SERVERFULL_HTTPS_PORT=10443 \
    SERVERFULL_UDP_PORT=53 \
    SERVERFULL_DOT_PORT=853 \
    SERVERFULL_DISABLE_HTTPS=true \
    SERVERFULL_DISABLE_UDP=true \
    SERVERFULL_DISABLE_TCP=true \
    SERVERFULL_DISABLE_DOT=true \
    SERVERFULL_ECH_ENABLED=false \
    SERVERFULL_DB_PATH=/var/lib/dns-worker/dns_worker.sqlite \
    DATABASE_SERVICE=File

# Fresh named volumes copy these directories on first mount.
# Data dir is owned by 10001 and mode 700. Config mount is read-only at runtime.
RUN mkdir -p /var/lib/dns-worker /etc/dns-worker /opt/dns-worker-security /tmp && \
    chown 10001:10001 /var/lib/dns-worker && \
    chmod 700 /var/lib/dns-worker && \
    chmod 755 /etc/dns-worker && \
    chmod 1777 /tmp

# Copy built application distribution assets and the canonical env template.
# Runtime requires .env.serverfull; do not bake a real .env into the image.
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/static ./static
COPY --from=builder /app/migrations ./migrations
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/.env.serverfull ./.env.serverfull

COPY scripts/security/app-entrypoint.sh /opt/dns-worker-security/app-entrypoint.sh
COPY scripts/security/app-preflight.mjs /opt/dns-worker-security/app-preflight.mjs
COPY scripts/security/app-healthcheck.mjs /opt/dns-worker-security/app-healthcheck.mjs
COPY scripts/security/container-checks.mjs /opt/dns-worker-security/container-checks.mjs

RUN chmod 0555 /opt/dns-worker-security/app-entrypoint.sh /opt/dns-worker-security/app-preflight.mjs /opt/dns-worker-security/app-healthcheck.mjs && \
    chmod 0444 /opt/dns-worker-security/container-checks.mjs

# HTTP Web Dashboard & DoH only. Raw DNS, DoT, and in-container HTTPS stay disabled.
EXPOSE 10080/tcp

VOLUME ["/var/lib/dns-worker", "/etc/dns-worker"]

# Loopback DoH probe with the public origin Host. Expect 404 for an impossible access point.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["bun", "/opt/dns-worker-security/app-healthcheck.mjs"]

USER 10001:10001

# Fail closed unless the egress-guard attestation is present, then exec the Bun bundle.
ENTRYPOINT ["/opt/dns-worker-security/app-entrypoint.sh"]
