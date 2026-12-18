/** Mandatory separation of the public DoH and private management origins. */
export interface HybridOrigins {
  doh: string;
  admin: string;
  allowLegacy: boolean;
}
export function httpsOrigin(value: unknown): string | null {
  if (typeof value !== "string" || !/^https:\/\/[a-zA-Z0-9.-]+(?::[0-9]{1,5})?\/?$/.test(value.trim())) return null;
  try {
    const u = new URL(value.trim());
    return u.protocol === "https:" && u.hostname.includes(".") ? u.origin : null;
  } catch { return null; }
}
export function hybridOrigins(env: { [key: string]: unknown }): HybridOrigins | null {
  const rawDoh = env.PUBLIC_DOH_ORIGIN;
  const rawAdmin = env.ADMIN_WEB_ORIGIN;
  if (!rawDoh && !rawAdmin) return null;
  const doh = httpsOrigin(rawDoh), admin = httpsOrigin(rawAdmin);
  if (!doh || !admin || doh === admin) throw new Error("Both distinct HTTPS origins are required for hybrid mode");
  if (env.HYBRID_ALLOW_LEGACY_TOKENS === "true") throw new Error("Legacy public DoH tokens are disabled; migrate device profiles to strong tokens");
  return { doh, admin, allowLegacy: false };
}
export const STRONG_ACCESS_KEY_REGEX = /^[a-zA-Z0-9]{26,32}$/;
/** Length/charset gate only. Authorization of 5-12 char tokens is a DB grandfather JOIN. */
export const LEGACY_ACCESS_KEY_REGEX = /^[a-zA-Z0-9]{5,12}$/;
export function isBoundAccessPoint(profile: { access_point_id?: string; unbound_access_point?: boolean; isEmergencyFallback?: boolean } | null): boolean {
  return Boolean(profile?.access_point_id && !profile.unbound_access_point && !profile.isEmergencyFallback);
}
export type HybridRoute = "public-doh" | "admin" | "reject";
export function classifyHybridRequest(request: Request, origins: HybridOrigins): HybridRoute {
  if (origins.allowLegacy) return "reject"; // Reject the removed global legacy bypass.
  const url = new URL(request.url);
  const key = url.pathname.slice(1);
  const strongKey = STRONG_ACCESS_KEY_REGEX.test(key);
  const legacyKey = LEGACY_ACCESS_KEY_REGEX.test(key);
  let onlyDnsParam = true;
  url.searchParams.forEach((_value, name) => { if (name !== "dns") onlyDnsParam = false; });
  const getDns = request.method === "GET" && url.searchParams.getAll("dns").length === 1 &&
    onlyDnsParam &&
    /^[a-zA-Z0-9_-]{16,87380}$/.test(url.searchParams.get("dns") || "");
  const postDns = request.method === "POST" && !url.search &&
    request.headers.get("content-type")?.split(";")[0].trim().toLowerCase() === "application/dns-message";
  if (url.origin === origins.doh) {
    // Legacy 5-12 char paths may reach DoH so existing mobileconfig URLs keep working.
    // handleDoHRequest still requires a live bound Access Point, and short tokens
    // additionally require the persisted grandfather snapshot. This is not a global bypass.
    return (strongKey || legacyKey) && (getDns || postDns) ? "public-doh" : "reject";
  }
  if (url.origin === origins.admin) {
    // No DoH nor unauthenticated shell setup on the administration origin.
    if (url.pathname === "/setup.sh" || ((strongKey || legacyKey) && (request.method === "POST" || request.method === "OPTIONS" || url.searchParams.has("dns") || request.headers.get("accept")?.includes("dns-message")))) return "reject";
    return "admin";
  }
  return "reject";
}
