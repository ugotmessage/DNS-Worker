#!/usr/bin/env bun
/**
 * Standalone container preflight. Refuses to start the Bun bundle unless the
 * process is unprivileged, the rootfs is read-only, required origins/Access
 * config are present, and the egress-guard attestation matches this netns.
 * Prints no secret values.
 */

import {
  assertConfigMountReadonly,
  assertDataVolume,
  assertGuardMarker,
  assertReadonlyRoot,
  assertRequiredRuntimeEnv,
  assertUnprivilegedRuntime,
} from './container-checks.mjs';

function main() {
  try {
    assertRequiredRuntimeEnv(process.env);
    assertUnprivilegedRuntime();
    assertReadonlyRoot();
    assertGuardMarker();
    assertDataVolume();
    assertConfigMountReadonly();
  } catch (err) {
    const message = err && err.message ? err.message : 'preflight failed';
    console.error(`[dns-worker preflight] ${message}`);
    process.exit(1);
  }
}

main();
