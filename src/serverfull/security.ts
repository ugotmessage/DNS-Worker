import type { Env } from '../types';
import { hybridOrigins } from '../router/hybrid';
import { getAccessConfig } from '../lib/cloudflareAccess';

/** Every server daemon launch requires the protected two-origin architecture. */
export function assertSecureServerConfiguration(env: Env): void {
  const origins = hybridOrigins(env);
  if (!origins) throw new Error('PUBLIC_DOH_ORIGIN and ADMIN_WEB_ORIGIN are mandatory; unprotected legacy mode is disabled');
  getAccessConfig(env);
  if (env.HYBRID_ALLOW_LEGACY_TOKENS === 'true') throw new Error('Rotate legacy Access Point tokens before enabling public DoH');
  if (origins.allowLegacy) throw new Error('Global legacy-token bypass is disabled; grandfathered Access Point tokens are authorized in the database');
}
