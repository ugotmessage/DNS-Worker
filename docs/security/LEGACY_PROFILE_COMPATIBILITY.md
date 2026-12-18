# Existing installed profile compatibility

The hardened public origin authorizes bound Access Point tokens on every request,
including cache hits. Profile keys never authorize public DoH requests.

Migration `0086` preserves only pre-existing 5–12 character AP tokens that are
bound to a profile owned by the same existing user. It seals the initial snapshot;
rerunning the migration cannot enroll a newly created short token. New APs retain
strong 26–32 character credentials.

Authorization joins the snapshot with the current AP, profile and user. Token,
owner or binding changes, and deletion of any of those identities, permanently
remove legacy eligibility through SQL triggers. Restoring the previous values does
not restore authorization. Renaming an AP or changing device metadata preserves
its installed profile. SQL statement splitting preserves complete trigger bodies.
No credential authorization result is cached.

This compatibility preserves the original credential's entropy; it cannot upgrade
an installed short credential without replacing that client's profile. Continue
using public-edge protocol restrictions and rate limits. Do not enable the rejected
global `HYBRID_ALLOW_LEGACY_TOKENS` bypass.

## Regression commands

```sh
npx tsx test/test_sql_trigger_split.ts
npx tsx test/test_legacy_bound_ap_tokens.ts
python3 scripts/research/run_regressions.py --help
node scripts/security/test-local.mjs
```

Tests use synthetic credentials and cover warm-cache authorization, log writing,
DNS TTL, metadata edits, revocation, binding changes, identity restoration and
migration replay. They must not use or publish real AP tokens or query logs.

## Deployment boundaries

Before cutover, back up the live SQLite database through the SQLite backup API,
persistent signing secret and configuration into a private same-host directory.
Validate integrity and signing-key continuity without printing their contents.
Validate UID 10001 ownership, read-only root filesystem, dropped capabilities and
egress restrictions in an isolated deployment before changing production volumes.

Keep the public DoH origin and existing AP credentials unchanged. The management
origin must generate installation URLs using `PUBLIC_DOH_ORIGIN`. Reverse proxies
must pass the management Host to the hardened application and admit both legacy
5–12 and strong 26–32 AP protocol paths on the public origin. Remove any old
compiled-asset rewrite when deploying the new frontend.

The concurrent ownership fixture validates synthetic WAL writes across old root
and new UID 10001 processes using production-equivalent `synchronous=NORMAL` and
`busy_timeout=5000`. This is evidence for planning, not proof of a completed live
migration. A live rollout must separately record backup, continuity, log writes,
permissions, health, rollback readiness and final traffic cutover.
