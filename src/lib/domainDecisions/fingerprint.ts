/**
 * Stable fingerprint of the pinned classifier configuration.
 * Learned verdicts are namespaced by this value and ignored after URL changes.
 */
export async function fingerprintClassifierConfig(classifierUrl: string): Promise<string> {
  const normalized = classifierUrl.trim();
  const bytes = new TextEncoder().encode(`domain-decision-classifier:v1:${normalized}`);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
