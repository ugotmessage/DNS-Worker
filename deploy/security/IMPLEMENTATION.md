# Hardened Docker deployment (PR2)

Default `compose.local.yaml` now starts an egress-guard plus the app. The app shares the guard network namespace (`network_mode: service:egress-guard`) and publishes only `127.0.0.1:10080` through the guard.

This directory and `scripts/security/**` are the deployment implementation. Application Access JWT verification remains owned by the main app workstream. Container preflight only requires that `PUBLIC_DOH_ORIGIN`, `ADMIN_WEB_ORIGIN`, `CF_ACCESS_TEAM_DOMAIN`, and `CF_ACCESS_AUD` are present and well-formed.

## Verified references

Registry index digests were read from Docker Hub Registry HTTP API `Docker-Content-Digest` on 2026-12-16. They were not invented.

| Image | Tag | Index digest | Extra verification |
| --- | --- | --- | --- |
| `node` | `22-bookworm-slim` | `sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070` | linux/amd64 config `NODE_VERSION=22.24.0` |
| `oven/bun` | `1.4.5-slim` | `sha256:b780593f3e10918cbdaec3d5a08d52224b9198069a65eb47812085c2ec007643` | label `org.opencontainers.image.version=1.4.5-slim`, revision `a7733435cf40429e3b35c36072769df2052b80f1` |
| `debian` | `trixie-slim` | `sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0` | guard userspace; same Debian family as the Bun slim image |

Sources:

- Docker Hub Registry: `https://registry-1.docker.io/v2/{library/node,oven/bun,library/debian}/manifests/<tag>`
- Bun 1.4.5 release: https://github.com/oven-sh/bun/releases/tag/bun-v1.4.5
- App outbound HTTP/3 uses `node:quic` and is documented in-tree as requiring Bun >= 1.4.5 (`src/utils/tlsConfig.ts`, `src/utils/http3Client.ts`)
- Quad9 recommended resolvers `9.9.9.9` and `149.112.112.112`: https://quad9.net/service/service-addresses-and-features/
- IPv4 special-purpose prefixes: https://www.iana.org/assignments/iana-ipv4-special-registry
- IPv6 special-purpose prefixes, including IPv4-mapped `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`: https://www.iana.org/assignments/iana-ipv6-special-registry
- Compose required interpolation `${VAR:?error}`: https://docs.docker.com/reference/compose-file/interpolation/
- nftables default-drop + established/loopback pattern: https://wiki.nftables.org/wiki-nftables/index.php/Simple_ruleset_for_a_workstation

## Runtime contract

Required Compose / `.env` values (no empty defaults):

```ini
PUBLIC_DOH_ORIGIN=https://dns.example.com
ADMIN_WEB_ORIGIN=https://admin.example.com
CF_ACCESS_TEAM_DOMAIN=example.cloudflareaccess.com
CF_ACCESS_AUD=replace-with-access-audience
```

Optional:

```ini
DNS_WORKER_LOCAL_PORT=10080
HYBRID_ALLOW_LEGACY_TOKENS=false
DNS_WORKER_BRIDGE_SUBNET=172.30.53.0/29
DNS_WORKER_BRIDGE_GATEWAY=172.30.53.1
DNS_WORKER_GUARD_IP=172.30.53.2
```

The canonical image file `/app/.env.serverfull` remains required. Do not bake a real `.env`.

Healthcheck: loopback `GET /00000000000000000000000000?dns=…` with `Host` from `PUBLIC_DOH_ORIGIN`, `X-Forwarded-Proto: https`, `X-Http-Version: 2`. Healthy only on **404**. `200` or `503` fail the probe. The probe never calls the Access-protected admin origin.

Existing volumes whose ownership is not UID/GID 10001 fail closed. Offline migration:

```sh
sudo scripts/security/migrate-volume-ownership.sh --project dns-worker --backup-dir /var/backups/dns-worker
```

The helper uses root only during migration, exact volume names only, backup plus SQLite header check, mode 0700/0600, and refuses silent JWT secret regeneration. It does not `chmod 777`.

## Local tests (no Docker daemon)

```sh
node scripts/security/test-local.mjs
```

## Limitations

- This environment has no local Docker daemon. Image build, Compose up, nftables load, named-volume copy-up, and live healthchecks were not executed here.
- Production host `.110` was not accessed.
- Guard healthchecks run as the Compose service user (`root`) because Docker cannot change the container user after `setpriv`. The check therefore inspects PID 1 for UID 10001 and dropped capabilities, and does not call `nft` after the drop.
- Docker published-port source addresses depend on the engine path (`docker-proxy` vs iptables DNAT). INPUT allows TCP/10080 only from the configured gateway or loopback, plus established replies. If a lab engine presents a different source, publish path needs a measured adjustment rather than a wider allow.
- nftables is namespace-local. It is not a host firewall and does not replace edge TLS, Cloudflare Access, or reverse-proxy policy.
- IPv6 DNS to Quad9 is intentionally not allowed; bootstrap DNS is IPv4-only to the two Quad9 addresses. Public TCP/443, TCP/853, and UDP/443 are allowed only after special-purpose destinations are dropped, and IPv6 only for `2000::/3` after those exclusions.
- Application JWT/Access enforcement is not implemented in these files.
- `getDefaultConfigDir()` falls back to XDG paths when `/etc/dns-worker` is read-only. Compose therefore sets `HOME=/tmp` and required origins through the environment. Operators who place `/etc/dns-worker/.env` on the read-only config volume can still have that file loaded if it exists.
- Fresh named volumes inherit image directory ownership. Pre-existing root-owned volumes need the offline helper before the unprivileged app can write SQLite or the JWT secret.
