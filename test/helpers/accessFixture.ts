/**
 * TEST ONLY helper for Cloudflare Access bootstrap fixtures.
 * Generates a local RSA key, JWKS document, and RS256 JWT, then authenticates
 * a real Request through authenticateCloudflareAccess. No production bypass.
 */

import { generateKeyPair, exportJWK, SignJWT, type JWK, type CryptoKey } from "jose";
import { authenticateCloudflareAccess } from "../../src/lib/cloudflareAccess";

export const ACCESS_FIXTURE_TEAM = "fixture.cloudflareaccess.com";
export const ACCESS_FIXTURE_AUD = "a".repeat(64);
export const ACCESS_FIXTURE_EMAIL = "fixture@example.com";
export const ACCESS_FIXTURE_JWKS_URL = `https://${ACCESS_FIXTURE_TEAM}/cdn-cgi/access/certs`;

export interface AccessFixture {
  team: string;
  audience: string;
  email: string;
  jwksUrl: string;
  publicJwk: JWK & { kid: string; alg: string; use: string };
  applyEnv(env: Record<string, unknown>): void;
  signJwt(claims?: Record<string, unknown>): Promise<string>;
  installJwksFetchStub(): () => void;
  withAccessJwt(request: Request, token?: string): Promise<Request>;
  authenticateRequest(request: Request, env: Record<string, unknown>): Promise<Request>;
  workerBootstrapToken: string;
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

let sharedFixture: Promise<AccessFixture> | null = null;

async function buildAccessFixture(): Promise<AccessFixture> {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const publicJwk = {
    ...(await exportJWK(publicKey)),
    kid: "fixture-key",
    alg: "RS256",
    use: "sig",
  } as JWK & { kid: string; alg: string; use: string };

  const fixture: AccessFixture = {
    team: ACCESS_FIXTURE_TEAM,
    audience: ACCESS_FIXTURE_AUD,
    email: ACCESS_FIXTURE_EMAIL,
    jwksUrl: ACCESS_FIXTURE_JWKS_URL,
    publicJwk,
    applyEnv(env) {
      env.CF_ACCESS_TEAM_DOMAIN = ACCESS_FIXTURE_TEAM;
      env.CF_ACCESS_AUD = ACCESS_FIXTURE_AUD;
      env.CF_ACCESS_BOOTSTRAP_EMAIL = ACCESS_FIXTURE_EMAIL;
    },
    async signJwt(claims = {}) {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({
        iss: `https://${ACCESS_FIXTURE_TEAM}`,
        aud: ACCESS_FIXTURE_AUD,
        iat: now,
        exp: now + 300,
        email: ACCESS_FIXTURE_EMAIL,
        ...claims,
      })
        .setProtectedHeader({ alg: "RS256", kid: "fixture-key" })
        .sign(privateKey as CryptoKey);
    },
    installJwksFetchStub() {
      const originalFetch = globalThis.fetch;
      globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        if (requestUrl(input) === ACCESS_FIXTURE_JWKS_URL) {
          return Response.json({ keys: [publicJwk] });
        }
        return originalFetch(input, init);
      }) as typeof fetch;
      return () => {
        globalThis.fetch = originalFetch;
      };
    },
    async withAccessJwt(request, token) {
      const headers = new Headers(request.headers);
      headers.set("Cf-Access-Jwt-Assertion", token ?? (await fixture.signJwt()));
      return new Request(request, { headers });
    },
    async authenticateRequest(request, env) {
      const authed = await fixture.withAccessJwt(request);
      const ok = await authenticateCloudflareAccess(authed, env);
      if (!ok) {
        throw new Error("TEST ONLY Access fixture failed to authenticate the request");
      }
      return authed;
    },
    workerBootstrapToken: "",
  };

  fixture.workerBootstrapToken = await fixture.signJwt();
  return fixture;
}

/** Shared per-process fixture so the Access JWKS cache stays consistent. */
export function getAccessFixture(): Promise<AccessFixture> {
  if (!sharedFixture) sharedFixture = buildAccessFixture();
  return sharedFixture;
}
