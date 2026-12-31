/**
 * Normalize user-entered domain or full URL input to a hostname only.
 * Paths, queries, fragments, credentials, and ports are discarded.
 * The website itself is never fetched.
 */

const HOSTNAME_RE =
  /^(?=.{1,253}$)(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

export interface NormalizedHostname {
  hostname: string;
  discardedPath: boolean;
}

export function normalizeDecisionHostname(raw: unknown): NormalizedHostname | { error: string } {
  if (typeof raw !== "string") {
    return { error: "invalid_input" };
  }

  let input = raw.trim();
  if (!input) {
    return { error: "empty_input" };
  }
  if (input.length > 2048) {
    return { error: "input_too_long" };
  }

  // Strip wrapping quotes or angle brackets commonly copied from chats.
  input = input.replace(/^['"<]+/, "").replace(/['">]+$/, "").trim();

  let discardedPath = false;
  let hostname = "";

  const looksLikeUrl = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(input) || input.startsWith("//");
  try {
    if (looksLikeUrl) {
      const url = new URL(input.startsWith("//") ? `https:${input}` : input);
      hostname = url.hostname;
      discardedPath = Boolean(
        (url.pathname && url.pathname !== "/") || url.search || url.hash || url.username || url.password || url.port
      );
    } else {
      // Bare host, host/path, or host:port/path — never treat the remainder as a fetch target.
      const withoutProto = input.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:/, "");
      const cut = withoutProto.split(/[/?#]/, 1)[0] || "";
      discardedPath = cut !== withoutProto || /[/?#]/.test(input);
      hostname = cut.replace(/:\d+$/, "");
      if (hostname.startsWith("[") && hostname.endsWith("]")) {
        hostname = hostname.slice(1, -1);
      }
    }
  } catch {
    return { error: "invalid_hostname" };
  }

  hostname = hostname.replace(/\.+$/, "").toLowerCase();
  if (!hostname) {
    return { error: "invalid_hostname" };
  }

  // IDNA via URL parser when possible.
  try {
    hostname = new URL(`https://${hostname}`).hostname.replace(/\.+$/, "").toLowerCase();
  } catch {
    return { error: "invalid_hostname" };
  }

  if (hostname.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
    return { error: "hostname_required" };
  }
  if (!HOSTNAME_RE.test(hostname) || hostname === "localhost" || hostname.endsWith(".localhost")) {
    return { error: "invalid_hostname" };
  }

  return { hostname, discardedPath };
}
