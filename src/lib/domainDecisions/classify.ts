import {
  DnsObservation,
  observationHasPublicAddress,
  observationIsAmbiguousFailure,
  observationIsNodata,
  observationIsNxdomain,
  observationIsSinkhole,
  ProbeReliability
} from "./observe";

export type ClassifierVerdict = "BLOCK" | "ALLOW" | "UNKNOWN";

export interface ClassificationResult {
  verdict: ClassifierVerdict;
  reliability: ProbeReliability;
  /** Internal comparison note; never a user-facing reason taxonomy. */
  comparison: "sinkhole" | "nxdomain_vs_resolver" | "nodata_vs_resolver" | "public_answer" | "ambiguous" | "unavailable";
}

/**
 * Reproducible BLOCK vs ALLOW classification from DNS wire answers.
 * DNS has no block-reason flag. Genuine nonexistence, transport failure,
 * and ambiguous answers stay UNKNOWN and must never be learned as ALLOW.
 */
export function classifyObservations(
  classifier: DnsObservation,
  ordinary: DnsObservation | null
): ClassificationResult {
  if (!classifier.ok || classifier.transportError) {
    return { verdict: "UNKNOWN", reliability: "none", comparison: "unavailable" };
  }
  if (classifier.truncated) {
    return { verdict: "UNKNOWN", reliability: "none", comparison: "ambiguous" };
  }

  if (observationIsSinkhole(classifier)) {
    return { verdict: "BLOCK", reliability: "high", comparison: "sinkhole" };
  }

  if (observationHasPublicAddress(classifier)) {
    return { verdict: "ALLOW", reliability: "high", comparison: "public_answer" };
  }

  if (observationIsNxdomain(classifier) || observationIsNodata(classifier)) {
    if (!ordinary || !ordinary.ok || ordinary.transportError || ordinary.truncated) {
      return { verdict: "UNKNOWN", reliability: "none", comparison: "unavailable" };
    }
    if (observationHasPublicAddress(ordinary) || observationIsSinkhole(ordinary)) {
      return {
        verdict: "BLOCK",
        reliability: "high",
        comparison: observationIsNxdomain(classifier) ? "nxdomain_vs_resolver" : "nodata_vs_resolver"
      };
    }
    // Both sides empty/NXDOMAIN: genuine nonexistence or shared NODATA — not ALLOW.
    return { verdict: "UNKNOWN", reliability: "low", comparison: "ambiguous" };
  }

  if (observationIsAmbiguousFailure(classifier)) {
    return { verdict: "UNKNOWN", reliability: "none", comparison: "ambiguous" };
  }

  return { verdict: "UNKNOWN", reliability: "low", comparison: "ambiguous" };
}
