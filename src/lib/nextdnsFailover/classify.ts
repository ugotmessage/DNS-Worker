import { Context } from "../../types";
import { ClassificationResult, classifyObservations } from "../domainDecisions/classify";
import { GOOGLE_DOH_RESOLVER_URL } from "../domainDecisions/constants";
import { DnsObservation } from "../domainDecisions/observe";
import { noteClassifierCall, probeDnsEndpoint } from "../domainDecisions/probe";
import { isNextDnsUrl, type NextDnsQuotaScope } from "../nextdnsQuota";
import { markAskedNextDns } from "../decisionStats";

const inflightClassifications = new Map<string, Promise<ClassificationResult>>();

export function resetDomainDecisionInflightForTests(): void {
  inflightClassifications.clear();
}

export async function classifyDomain(
  classifierUrl: string,
  domain: string,
  quota?: NextDnsQuotaScope,
  context?: Context
): Promise<ClassificationResult> {
  if (isNextDnsUrl(classifierUrl)) markAskedNextDns(context, classifierUrl);
  const key = `${classifierUrl}\0${domain}`;
  const existing = inflightClassifications.get(key);
  if (existing) return existing;

  const pending = (async () => {
    noteClassifierCall();
    const classifierA = await probeDnsEndpoint(classifierUrl, domain, "A", quota, context);
    let classifierObs: DnsObservation = classifierA;
    if (classifierA.ok && classifierA.rcode === 0 && classifierA.answers.every((a) => a.type !== "A" && a.type !== "AAAA")) {
      const classifierAaaa = await probeDnsEndpoint(classifierUrl, domain, "AAAA", quota, context);
      if (classifierAaaa.ok) classifierObs = classifierAaaa.answers.length ? classifierAaaa : classifierA;
    }

    const needsOrdinary =
      classifierObs.ok &&
      (classifierObs.rcode === 3 ||
        (classifierObs.rcode === 0 &&
          !classifierObs.answers.some((a) => a.type === "A" || a.type === "AAAA")));

    let ordinary: DnsObservation | null = null;
    if (needsOrdinary) {
      const ordinaryA = await probeDnsEndpoint(GOOGLE_DOH_RESOLVER_URL, domain, "A", undefined, context);
      ordinary = ordinaryA;
      if (ordinaryA.ok && ordinaryA.rcode === 0 && !ordinaryA.answers.some((a) => a.type === "A" || a.type === "AAAA")) {
        ordinary = await probeDnsEndpoint(GOOGLE_DOH_RESOLVER_URL, domain, "AAAA", undefined, context);
      }
    }

    return classifyObservations(classifierObs, ordinary);
  })().finally(() => {
    inflightClassifications.delete(key);
  });

  inflightClassifications.set(key, pending);
  return pending;
}

export async function classifyDomainWithDeadline(
  classifierUrl: string,
  domain: string,
  deadlineMs: number,
  quota?: NextDnsQuotaScope,
  context?: Context
): Promise<ClassificationResult> {
  const remaining = deadlineMs - Date.now();
  if (remaining <= 0) {
    return { verdict: "UNKNOWN", reliability: "none", comparison: "unavailable" };
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      classifyDomain(classifierUrl, domain, quota, context),
      new Promise<ClassificationResult>((resolve) => {
        timer = setTimeout(() => {
          resolve({ verdict: "UNKNOWN", reliability: "none", comparison: "unavailable" });
        }, remaining);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
