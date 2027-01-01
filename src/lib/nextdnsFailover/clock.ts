let nowMsOverride: number | null = null;

export function failoverNowMs(): number {
  return nowMsOverride ?? Date.now();
}

export function failoverNowSec(): number {
  return Math.floor(failoverNowMs() / 1000);
}

export function setFailoverNowForTests(ms: number | null): void {
  nowMsOverride = ms;
}
