import { ProfileSettings } from "../../types";
import { fingerprintClassifierConfig } from "../domainDecisions/fingerprint";
import { sanitizeDomainDecisionSettings } from "../domainDecisions/settings";
import { DomainDecisionModel } from "../../models/domainDecision";
import {
  configuredClassifierUrls,
  mergeDomainDecisionPayload,
  persistableDomainDecisions,
  sanitizeFailoverSettings
} from "./settings";

export function sanitizePersistedDomainDecisions(
  incoming: unknown,
  previous?: ProfileSettings["domain_decisions"]
): { ok: true; value: NonNullable<ProfileSettings["domain_decisions"]> } | { ok: false; error: string } {
  const merged = mergeDomainDecisionPayload(incoming, previous);
  const failover = sanitizeFailoverSettings(merged);
  if (!failover.ok) return failover;
  const legacyInput = merged && typeof merged === "object" ? { ...(merged as Record<string, unknown>) } : {};
  if (!legacyInput.classifier_url && failover.value.endpoints[0]?.url) {
    legacyInput.classifier_url = failover.value.endpoints[0].url;
  }
  const legacy = sanitizeDomainDecisionSettings(legacyInput);
  if (!legacy.ok) return legacy;
  return {
    ok: true,
    value: persistableDomainDecisions(legacy.value, failover.value) as NonNullable<ProfileSettings["domain_decisions"]>
  };
}

export async function fingerprintsForSettings(settings: ProfileSettings | null | undefined): Promise<string[]> {
  const urls = configuredClassifierUrls(settings);
  const fps: string[] = [];
  for (const url of urls) {
    fps.push(await fingerprintClassifierConfig(url));
  }
  return fps;
}

export async function invalidateLearnedForSettings(
  model: DomainDecisionModel,
  profileId: string,
  settings: ProfileSettings
): Promise<void> {
  const fps = await fingerprintsForSettings(settings);
  if (!fps.length) {
    await model.deleteLearnedForProfile(profileId);
    return;
  }
  await model.deleteLearnedExceptFingerprints(profileId, fps);
}
