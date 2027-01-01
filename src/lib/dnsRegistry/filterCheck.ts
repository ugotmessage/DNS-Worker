/**
 * The account's one shared filtering test question.
 *
 * Every DNS filtering entry of an account is a backup of the same
 * filtering policy, so they all verify against the same question:
 * one expected-block domain (plus one expected-allow domain for
 * baseline/abnormal rounds), picked by the system from the account's
 * whole learned-verdict pool — every profile, every classifier
 * fingerprint, one pool. A backup entry that is rarely asked has no
 * verdicts of its own and must not wait to earn some; an entry that
 * does not block the shared question is exactly the filtering
 * inconsistency the check exists to report.
 *
 * The question is pinned in dns_registry_filter_check once picked, so
 * later rounds keep asking the same thing instead of hopping to a
 * domain that still blocks and masking a failure. The allow side may
 * be filled in later when the account learns its first ALLOW verdict;
 * the block side never changes. Changing an entry's URL does not
 * clear the question — it belongs to the account's policy, not to
 * any single entry.
 */
import { D1Database } from "@cloudflare/workers-types";
import { DnsRegistryModel } from "../../models/dnsRegistry";
import { normalizeDecisionHostname } from "../domainDecisions/normalize";

function validLearnedDomain(domain: string): string | null {
  const normalized = normalizeDecisionHostname(domain);
  if ("error" in normalized || normalized.discardedPath) return null;
  // Learned rows store bare hostnames; anything that normalizes to a
  // different value is malformed data, not a test domain.
  return normalized.hostname === domain ? domain : null;
}

/**
 * Pick test domains from the account's whole learned-verdict pool: every
 * profile, every classifier fingerprint — one pool, one question. The
 * most recent usable BLOCK and ALLOW verdicts win, excluding malformed
 * domains and any domain the user manually overrode in any of the
 * account's profiles (an override means the learned verdict is not the
 * policy the user wants enforced).
 */
async function pickFromAccountPool(
  db: D1Database,
  ownerId: string
): Promise<{ blockDomain: string | null; allowDomain: string | null }> {
  const { results } = await db
    .prepare(
      `SELECT v.domain AS domain, v.verdict AS verdict, v.learned_at AS learned_at
         FROM domain_learned_verdicts v
         JOIN profiles p ON p.id = v.profile_id
        WHERE p.owner_id = ?
          AND NOT EXISTS (
            SELECT 1 FROM domain_manual_overrides o
             JOIN profiles op ON op.id = o.profile_id
            WHERE op.owner_id = p.owner_id AND o.domain = v.domain
          )
        ORDER BY v.learned_at DESC, v.domain ASC
        LIMIT 500`
    )
    .bind(ownerId)
    .all<{ domain: string; verdict: string; learned_at: number }>()
    .catch(() => ({ results: [] as Array<{ domain: string; verdict: string; learned_at: number }> }));
  let blockDomain: string | null = null;
  let allowDomain: string | null = null;
  for (const row of results || []) {
    const domain = validLearnedDomain(row.domain);
    if (!domain) continue;
    if (row.verdict === "BLOCK" && !blockDomain && domain !== allowDomain) blockDomain = domain;
    if (row.verdict === "ALLOW" && !allowDomain && domain !== blockDomain) allowDomain = domain;
    if (blockDomain && allowDomain) break;
  }
  return { blockDomain, allowDomain };
}

export interface SharedFilterCheckDomains {
  blockDomain: string;
  allowDomain: string | null;
}

/**
 * The account's one shared test question, pinned once picked so later
 * rounds keep asking the same thing: if filtering stops blocking it,
 * the check reports the failure instead of hopping to a domain that
 * still blocks. The allow side may be filled in later when the account
 * learns its first ALLOW verdict; the block side never changes.
 *
 * Upgrade path: before 0097 each entry pinned its own question. When
 * the shared row does not exist yet, seed it from an existing entry's
 * pinned auto domains (healthy entries first) so the question the
 * account already verifies against does not change under it.
 */
export async function resolveSharedFilterCheck(
  db: D1Database,
  ownerId: string
): Promise<SharedFilterCheckDomains | null> {
  const model = new DnsRegistryModel(db);
  const stored = await model.getSharedFilterCheck(ownerId);
  let blockDomain = stored?.block_domain ? validLearnedDomain(stored.block_domain) : null;
  let allowDomain = stored?.allow_domain ? validLearnedDomain(stored.allow_domain) : null;
  if (allowDomain && allowDomain === blockDomain) allowDomain = null;

  if (!blockDomain) {
    const entries = await model.listByOwner(ownerId).catch(() => []);
    const seeded = entries
      .filter((e) => e.filter_check_source === "auto" && e.filter_check_block_domain
        && validLearnedDomain(e.filter_check_block_domain))
      .sort((a, b) =>
        Number(b.health_status === "healthy") - Number(a.health_status === "healthy")
        || (b.last_check_at || 0) - (a.last_check_at || 0)
        || a.created_at - b.created_at)[0];
    if (seeded) {
      blockDomain = validLearnedDomain(seeded.filter_check_block_domain!);
      const seededAllow = seeded.filter_check_allow_domain
        ? validLearnedDomain(seeded.filter_check_allow_domain)
        : null;
      if (!allowDomain && seededAllow && seededAllow !== blockDomain) allowDomain = seededAllow;
    }
  }
  if (!blockDomain || !allowDomain) {
    const picked = await pickFromAccountPool(db, ownerId);
    if (!blockDomain) blockDomain = picked.blockDomain;
    if (!allowDomain && picked.allowDomain && picked.allowDomain !== blockDomain) {
      allowDomain = picked.allowDomain;
    }
  }
  if (!blockDomain) return null;
  if (stored?.block_domain !== blockDomain || (stored?.allow_domain || null) !== allowDomain) {
    await model.upsertSharedFilterCheck(
      ownerId, blockDomain, allowDomain, Math.floor(Date.now() / 1000)
    );
  }
  return { blockDomain, allowDomain };
}

