/**
 * @file test_fresh_authorization.ts
 * @description Per-request session authorization and Turso SELECT-cache isolation tests.
 */

import assert from "node:assert/strict";
import { getCurrentUser } from "../src/lib/middleware";
import { signJWT, importJwtSecret } from "../src/lib/jwt";
import { TursoD1Database } from "../src/lib/turso/database";
import { safeFetchRuntime, type SafeFetchFn } from "../src/utils/safeFetch";
import type { Env } from "../src/types";

const JWT_SECRET = "fresh_auth_super_secret_jwt_key_that_is_long_enough_123456";

interface SessionRow {
  id: string;
  session_id: string;
  user_id: string;
  username: string;
  role: string;
  pin_hash: string | null;
  session_lock_timeout: number;
  is_paused: number;
  created_at: number;
  last_active_at: number;
  expires_at: number;
}

function liveSession(overrides: Partial<SessionRow> = {}): SessionRow {
  const now = Math.floor(Date.now() / 1000);
  return {
    id: "sess_fresh_1",
    session_id: "sess_fresh_1",
    user_id: "user_1",
    username: "alice",
    role: "admin",
    pin_hash: null,
    session_lock_timeout: 15,
    is_paused: 0,
    created_at: now - 30,
    last_active_at: now - 30,
    expires_at: now + 3600,
    ...overrides,
  };
}

function createAuthDb(read: () => Promise<SessionRow | null>): { db: any; reads: { count: number } } {
  const reads = { count: 0 };
  const db = {
    prepare(query: string) {
      return {
        bind() {
          return {
            async first() {
              if (query.includes("FROM sessions")) {
                reads.count += 1;
                return read();
              }
              return null;
            },
            async run() {
              return { success: true };
            },
          };
        },
      };
    },
  };
  return { db, reads };
}

async function signedSessionToken(sessionId: string, userId: string, role: string): Promise<string> {
  const jwtKey = await importJwtSecret(JWT_SECRET);
  const now = Math.floor(Date.now() / 1000);
  return signJWT({ userId, role, sessionId, exp: now + 3600 }, jwtKey);
}

function authRequest(token: string): Request {
  return new Request("https://example.com/api/profiles", {
    headers: { Authorization: `Bearer ${token}` },
  });
}

function hranaOk(row: Record<string, string>): Response {
  const cols = Object.keys(row).map((name) => ({ name }));
  const values = Object.values(row).map((value) => ({ type: "text", value }));
  return new Response(JSON.stringify({
    results: [
      {
        type: "ok",
        response: {
          type: "execute",
          result: {
            cols,
            rows: [values],
            affected_row_count: 0,
            last_insert_rowid: null,
          },
        },
      },
      { type: "ok", response: { type: "close" } },
    ],
  }), { status: 200, headers: { "Content-Type": "application/json" } });
}

async function testGetCurrentUserFreshness(): Promise<void> {
  const token = await signedSessionToken("sess_fresh_1", "user_1", "admin");

  // Successful request reads the session on every call.
  {
    const { db, reads } = createAuthDb(async () => liveSession());
    const env: Env = { DB: db, ASSETS: null, JWT_SECRET, SESSION_LAST_ACTIVE_UPDATE_INTERVAL: "3600" };
    const first = await getCurrentUser(authRequest(token), env);
    const second = await getCurrentUser(authRequest(token), env);
    assert.ok(first, "Valid signed session JWT must authorize");
    assert.equal(first.role, "admin");
    assert.ok(second, "Second request must re-validate the live session");
    assert.equal(reads.count, 2, "Each request must re-read session+user from DB");
  }

  // Session revocation is visible on the next request even with the same JWT.
  {
    let revoked = false;
    const { db, reads } = createAuthDb(async () => (revoked ? null : liveSession()));
    const env: Env = { DB: db, ASSETS: null, JWT_SECRET, SESSION_LAST_ACTIVE_UPDATE_INTERVAL: "3600" };
    const first = await getCurrentUser(authRequest(token), env);
    assert.ok(first);
    revoked = true;
    const second = await getCurrentUser(authRequest(token), env);
    assert.equal(second, null, "Revoked session must not authorize on the next request");
    assert.equal(reads.count, 2);
  }

  // Database errors fail closed instead of reusing a prior positive result.
  {
    let shouldFail = false;
    const { db } = createAuthDb(async () => {
      if (shouldFail) throw new Error("D1_ERROR: session lookup failed");
      return liveSession();
    });
    const env: Env = { DB: db, ASSETS: null, JWT_SECRET, SESSION_LAST_ACTIVE_UPDATE_INTERVAL: "3600" };
    assert.ok(await getCurrentUser(authRequest(token), env));
    shouldFail = true;
    const failed = await getCurrentUser(authRequest(token), env);
    assert.equal(failed, null, "DB error must fail closed on the next request");
  }

  // Role changes come from the database, not the JWT claim.
  {
    let role = "admin";
    const { db } = createAuthDb(async () => liveSession({ role }));
    const env: Env = { DB: db, ASSETS: null, JWT_SECRET, SESSION_LAST_ACTIVE_UPDATE_INTERVAL: "3600" };
    const first = await getCurrentUser(authRequest(token), env);
    assert.equal(first?.role, "admin");
    role = "user";
    const second = await getCurrentUser(authRequest(token), env);
    assert.equal(second?.role, "user", "Role demotion must take effect without waiting for JWT expiry");
  }

  // JWT userId must match the session owner.
  {
    const { db } = createAuthDb(async () => liveSession({ user_id: "user_other" }));
    const env: Env = { DB: db, ASSETS: null, JWT_SECRET, SESSION_LAST_ACTIVE_UPDATE_INTERVAL: "3600" };
    const mismatched = await getCurrentUser(authRequest(token), env);
    assert.equal(mismatched, null, "Session owner mismatch must reject the signed JWT");
  }
}

async function testTursoSelectCacheIsolation(): Promise<void> {
  const originalSafeFetch = safeFetchRuntime.fetch;
  let pipelineHits = 0;
  safeFetchRuntime.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    assert.match(url, /\/v2\/pipeline$/);
    pipelineHits += 1;
    const body = typeof init?.body === "string" ? init.body : "";
    const payload = JSON.parse(body) as { requests?: Array<{ type: string; stmt?: { sql: string } }> };
    const sql = payload.requests?.find((item) => item.type === "execute")?.stmt?.sql || "";
    return hranaOk({ sql_echo: sql.slice(0, 24) || "ok" });
  }) as SafeFetchFn;

  try {
    const db = new TursoD1Database("https://mock-turso.example.com", "fresh-auth-token", false);

    pipelineHits = 0;
    await db.prepare("SELECT name FROM lists WHERE id = ?").bind("registration_enabled").first();
    await db.prepare("SELECT name FROM lists WHERE id = ?").bind("registration_enabled").first();
    assert.equal(pipelineHits, 1, "Normal safe tables may reuse the in-memory SELECT cache");

    for (const sql of [
      "SELECT id, token FROM access_points WHERE token = ?",
      "SELECT id, user_id FROM sessions WHERE id = ?",
      "SELECT id, role FROM users WHERE id = ?",
      "SELECT value FROM system_settings WHERE key = ?",
    ]) {
      pipelineHits = 0;
      await db.prepare(sql).bind("probe").first();
      await db.prepare(sql).bind("probe").first();
      assert.equal(pipelineHits, 2, `${sql} must hit Turso on every SELECT`);
    }
  } finally {
    safeFetchRuntime.fetch = originalSafeFetch;
  }
}

async function run(): Promise<void> {
  console.log(">>> [TEST] Fresh authorization and Turso cache isolation...");
  await testGetCurrentUserFreshness();
  await testTursoSelectCacheIsolation();
  console.log("[PASS] Fresh authorization and Turso SELECT-cache isolation tests passed!");
}

run().catch((err) => {
  console.error("[FAIL] test_fresh_authorization failed:", err);
  process.exit(1);
});
