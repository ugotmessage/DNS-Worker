import { createRemoteJWKSet, customFetch, jwtVerify, type JWTPayload } from 'jose';

export interface AccessConfig { issuer: string; audience: string; certs: URL }
export function getAccessConfig(env: Record<string, unknown>): AccessConfig {
  const team = String(env.CF_ACCESS_TEAM_DOMAIN || '').trim().toLowerCase();
  const audience = String(env.CF_ACCESS_AUD || '').trim();
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/.test(team) ||
      !/^[a-f0-9]{64}$/i.test(audience)) {
    throw new Error('Configure a Cloudflare Access team hostname and application AUD tag');
  }
  const issuer = `https://${team}`;
  return { issuer, audience, certs: new URL(`${issuer}/cdn-cgi/access/certs`) };
}

/** Only the operator-pinned Cloudflare endpoint is fetched, never JWT jku/iss URLs. */
export function createAccessVerifier(fetcher: typeof fetch = (...args) => fetch(...args)) {
  const resolvers = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
  return async (request: Request, env: Record<string, unknown>): Promise<JWTPayload | null> => {
    const token = request.headers.get('Cf-Access-Jwt-Assertion');
    if (!token || token.length > 16_384 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) return null;
    try {
      const config = getAccessConfig(env);
      let keys = resolvers.get(config.issuer);
      if (!keys) {
        if (resolvers.size >= 8) resolvers.delete(resolvers.keys().next().value!);
        keys = createRemoteJWKSet(config.certs, {
          timeoutDuration: 3000, cooldownDuration: 30_000, cacheMaxAge: 60_000,
          [customFetch]: async (url, init) => {
            if (String(url) !== config.certs.href) throw new Error('Unexpected Access JWKS URL');
            const response = await fetcher(url, { ...init, redirect: 'manual' });
            if (response.status !== 200 || Number(response.headers.get('content-length') || 0) > 65_536) {
              await response.body?.cancel();
              throw new Error('Access JWKS unavailable');
            }
            const reader = response.body?.getReader();
            if (!reader) throw new Error('Empty Access JWKS');
            const chunks: Uint8Array[] = []; let size = 0;
            try {
              while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                size += value.length;
                if (size > 65_536) throw new Error('Oversized Access JWKS');
                chunks.push(value);
              }
            } finally { await reader.cancel().catch(() => {}); }
            const body = new Uint8Array(size); let offset = 0;
            for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.length; }
            const json = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(body));
            if (!Array.isArray(json.keys) || json.keys.length === 0 || json.keys.length > 8) throw new Error('Invalid Access JWKS');
            return Response.json({ keys: json.keys });
          }
        });
        resolvers.set(config.issuer, keys);
      }
      const { payload } = await jwtVerify(token, keys, {
        algorithms: ['RS256'], issuer: config.issuer, audience: config.audience,
        requiredClaims: ['exp', 'iat', 'iss', 'aud'], maxTokenAge: '24h', clockTolerance: 0,
      });
      return payload;
    } catch { return null; } // No stale-key fallback, unverified identity, or token logging.
  };
}

export const verifyCloudflareAccess = createAccessVerifier();

const authenticatedIdentities = new WeakMap<Request, JWTPayload>();
export async function authenticateCloudflareAccess(request: Request, env: Record<string, unknown>): Promise<boolean> {
  const identity = await verifyCloudflareAccess(request, env);
  if (!identity) return false;
  authenticatedIdentities.set(request, identity);
  return true;
}
/** Initial administrator must be the operator's explicitly nominated signed Access identity. */
export function isAccessBootstrapOwner(request: Request, env: Record<string, unknown>): boolean {
  const expected = String(env.CF_ACCESS_BOOTSTRAP_EMAIL || '').trim().toLowerCase();
  const email = authenticatedIdentities.get(request)?.email;
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(expected) && typeof email === 'string' && email.toLowerCase() === expected;
}
