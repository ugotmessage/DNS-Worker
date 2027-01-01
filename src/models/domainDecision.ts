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
