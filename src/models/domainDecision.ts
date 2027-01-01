import { D1Database } from "@cloudflare/workers-types";

export type StoredVerdict = "BLOCK" | "ALLOW";

export interface LearnedVerdictRow {
  profile_id: string;
  classifier_fp: string;
  domain: string;
  verdict: StoredVerdict;
  learned_at: number;
}

export interface ManualOverrideRow {
  profile_id: string;
  domain: string;
  verdict: StoredVerdict;
  updated_at: number;
}

export class DomainDecisionModel {
  constructor(private db: D1Database) {}

  async getLearned(profileId: string, classifierFp: string, domain: string): Promise<LearnedVerdictRow | null> {
    return this.db
      .prepare(
        "SELECT profile_id, classifier_fp, domain, verdict, learned_at FROM domain_learned_verdicts WHERE profile_id = ? AND classifier_fp = ? AND domain = ?"
      )
      .bind(profileId, classifierFp, domain)
      .first<LearnedVerdictRow>();
  }

  async upsertLearned(profileId: string, classifierFp: string, domain: string, verdict: StoredVerdict): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    await this.db
      .prepare(
        `INSERT INTO domain_learned_verdicts (profile_id, classifier_fp, domain, verdict, learned_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(profile_id, classifier_fp, domain) DO UPDATE SET verdict = excluded.verdict, learned_at = excluded.learned_at`
      )
      .bind(profileId, classifierFp, domain, verdict, now)
      .run();
  }

  async listLearned(profileId: string, classifierFp: string, limit = 500): Promise<LearnedVerdictRow[]> {
    const { results } = await this.db
      .prepare(
        "SELECT profile_id, classifier_fp, domain, verdict, learned_at FROM domain_learned_verdicts WHERE profile_id = ? AND classifier_fp = ? ORDER BY learned_at DESC LIMIT ?"
      )
      .bind(profileId, classifierFp, limit)
      .all<LearnedVerdictRow>();
    return results || [];
  }

  /**
   * Recent learned verdicts across the profile's current DNS filtering
   * sources, one row per domain. A domain learned as BLOCK by any source
   * shows as BLOCK, matching live resolution where any block wins.
   */
  async listRecentLearned(
    profileId: string,
    classifierFps: string[],
    limit = 20
  ): Promise<Array<{ domain: string; verdict: StoredVerdict; learned_at: number }>> {
    const fps = [...new Set(classifierFps.filter(Boolean))];
    if (!fps.length) return [];
    const placeholders = fps.map(() => "?").join(", ");
    const { results } = await this.db
      .prepare(
        `SELECT domain,
                CASE WHEN SUM(CASE WHEN verdict = 'BLOCK' THEN 1 ELSE 0 END) > 0
                     THEN 'BLOCK' ELSE 'ALLOW' END AS verdict,
                MAX(learned_at) AS learned_at
         FROM domain_learned_verdicts
         WHERE profile_id = ? AND classifier_fp IN (${placeholders})
         GROUP BY domain
         ORDER BY learned_at DESC, domain ASC
         LIMIT ?`
      )
      .bind(profileId, ...fps, limit)
      .all<{ domain: string; verdict: StoredVerdict; learned_at: number }>();
    return results || [];
  }

  /** Total distinct learned domains across the current filtering sources. */
  async countLearned(profileId: string, classifierFps: string[]): Promise<number> {
    const fps = [...new Set(classifierFps.filter(Boolean))];
    if (!fps.length) return 0;
    const placeholders = fps.map(() => "?").join(", ");
    const row = await this.db
      .prepare(
        `SELECT COUNT(DISTINCT domain) AS total FROM domain_learned_verdicts
         WHERE profile_id = ? AND classifier_fp IN (${placeholders})`
      )
      .bind(profileId, ...fps)
      .first<{ total: number }>();
    return Number(row?.total || 0);
  }

  async deleteLearnedForProfile(profileId: string): Promise<void> {
    await this.db.prepare("DELETE FROM domain_learned_verdicts WHERE profile_id = ?").bind(profileId).run();
  }

  async deleteLearnedExceptFingerprint(profileId: string, classifierFp: string): Promise<void> {
    await this.deleteLearnedExceptFingerprints(profileId, [classifierFp]);
  }

  async deleteLearnedExceptFingerprints(profileId: string, classifierFps: string[]): Promise<void> {
    const fps = classifierFps.filter(Boolean);
    if (!fps.length) {
      await this.deleteLearnedForProfile(profileId);
      return;
    }
    const placeholders = fps.map(() => "?").join(", ");
    await this.db
      .prepare(`DELETE FROM domain_learned_verdicts WHERE profile_id = ? AND classifier_fp NOT IN (${placeholders})`)
      .bind(profileId, ...fps)
      .run();
  }

  async deleteLearnedForFingerprint(profileId: string, classifierFp: string): Promise<void> {
    await this.db
      .prepare("DELETE FROM domain_learned_verdicts WHERE profile_id = ? AND classifier_fp = ?")
      .bind(profileId, classifierFp)
      .run();
  }

  async getOverride(profileId: string, domain: string): Promise<ManualOverrideRow | null> {
    return this.db
      .prepare("SELECT profile_id, domain, verdict, updated_at FROM domain_manual_overrides WHERE profile_id = ? AND domain = ?")
      .bind(profileId, domain)
      .first<ManualOverrideRow>();
  }

  async upsertOverride(profileId: string, domain: string, verdict: StoredVerdict): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    await this.db
      .prepare(
        `INSERT INTO domain_manual_overrides (profile_id, domain, verdict, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(profile_id, domain) DO UPDATE SET verdict = excluded.verdict, updated_at = excluded.updated_at`
      )
      .bind(profileId, domain, verdict, now)
      .run();
  }

  async deleteOverride(profileId: string, domain: string): Promise<void> {
    await this.db
      .prepare("DELETE FROM domain_manual_overrides WHERE profile_id = ? AND domain = ?")
      .bind(profileId, domain)
      .run();
  }

  async listOverrides(profileId: string, limit = 500): Promise<ManualOverrideRow[]> {
    const { results } = await this.db
      .prepare(
        "SELECT profile_id, domain, verdict, updated_at FROM domain_manual_overrides WHERE profile_id = ? ORDER BY updated_at DESC LIMIT ?"
      )
      .bind(profileId, limit)
      .all<ManualOverrideRow>();
    return results || [];
  }
}
