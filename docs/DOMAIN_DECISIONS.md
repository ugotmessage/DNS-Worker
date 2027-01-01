# Domain decisions (NextDNS first layer)

This document describes the opt-in per-profile domain decision layer. It does not include real profile identifiers, tokens, classifier URLs, or user query data.

## Architecture

1. Existing custom rules, list exceptions, rewrites, Bloom lists, and default policy keep their current precedence.
2. When `settings.domain_decisions.enabled` is true, unmatched queries consult:
   - manual override (`BLOCK` / `ALLOW`) — highest priority inside this layer
   - learned verdict namespaced by classifier configuration fingerprint
   - optional NextDNS classifier, at most one in-flight classification per classifier URL + hostname
3. Learned or override `BLOCK` is enforced locally with the profile block mode.
4. Learned or override `ALLOW` is resolved with Google DoH `https://dns.google/dns-query` through the existing safe transport.
5. The existing DNS wire cache still keys by profile, query, and TTL. Override, reset, learning writes that change live policy, and classifier URL changes clear that profile cache immediately. Token checks remain per request on the public DoH path.

If `domain_decisions` is absent and the profile upstream is a NextDNS HTTPS endpoint, the decision layer and learning turn on, and that upstream is the classifier. An explicit `enabled: false` keeps the previous behavior. Profiles whose upstream is not NextDNS stay off until configured.

NextDNS queries for the current config are counted per profile and calendar month in Asia/Taipei. The free-plan limit used by the guard is 300,000. Learned and manual verdicts continue after the limit. New NextDNS classifications pause, and undecided names follow the unknown policy.

## Data model

Additive migration `0087_domain_decisions.sql`:

- `domain_learned_verdicts(profile_id, classifier_fp, domain, verdict, learned_at)`
- `domain_manual_overrides(profile_id, domain, verdict, updated_at)`

Only hostname and verdict are stored. IP answers stay in the short-lived DNS wire cache, not in these tables.

Classifier settings live in profile JSON:

```json
{
  "domain_decisions": {
    "enabled": false,
    "classifier_url": "https://dns.nextdns.io/<config-id>",
    "learning_enabled": false,
    "unknown_policy": "BLOCK"
  }
}
```

`learning_enabled` defaults off. Learning cannot be enabled without a classifier URL. Changing the classifier URL invalidates learned rows for the previous fingerprint.

## Hostname scope

User input may be a domain or a full URL. The server stores and logs only the normalized hostname. Paths, query strings, fragments, credentials, and ports are discarded before storage. The entered website is never fetched. DNS filtering cannot apply URL-path rules.

## Classification semantics

DNS wire answers have no block-reason flag. Classification is therefore based on reproducible answer shape:

| Classifier observation | Ordinary Google resolver | Verdict | Learned? |
| --- | --- | --- | --- |
| Sinkhole / null IP (`0.0.0.0`, `::`, loopback) | not required | `BLOCK` | yes, if learning on |
| Public A/AAAA | not required | `ALLOW` | yes, if learning on |
| NXDOMAIN or NODATA | public answers | `BLOCK` | yes, if learning on |
| NXDOMAIN or NODATA | also NXDOMAIN/NODATA | `UNKNOWN` | never |
| Transport failure, SERVFAIL, truncated, ambiguous | any | `UNKNOWN` | never |

Genuine nonexistent names, exhausted/non-filtering classifiers, and transport errors stay `UNKNOWN`. They never write a learned `ALLOW` record.

A quota-exhausted NextDNS plan may answer like a non-filtering resolver. That is why learning stays off until a usable classifier endpoint is configured. This implementation does not rotate accounts or bypass quota.

## Unknown / unavailable policy

If the feature is enabled and the verdict is unknown, learning is off, or the classifier is unavailable:

- default `unknown_policy=BLOCK` (no silent allow)
- optional `FAIL` returns SERVFAIL

Decision-table read/write errors fail closed (`FAIL`). They do not fall back to unfiltered resolution.

## API

Owner-only, session + CSRF protected like other profile routes:

- `GET /api/profiles/:id/domain-decisions` — settings plus saved hostname verdicts
- `PATCH /api/profiles/:id/domain-decisions` — enable feature, classifier URL, learning switch, unknown policy
- `POST /api/profiles/:id/domain-decisions/test` — observational test; does not save overrides or learned rows
- `PUT /api/profiles/:id/domain-decisions/override` — force `BLOCK` or `ALLOW`
- `DELETE /api/profiles/:id/domain-decisions/override` — restore automatic learned/classifier decision

Classifier URLs must be HTTPS and pass existing `isSafeUrl` SSRF checks. Connect-time target checks remain in the shared DoH transport. The classifier endpoint must be distinct from Google DoH.

Cross-owner access returns 404. Unauthenticated calls return 401. Mutating calls without CSRF return 403.

## UI flow

Custom Rules now starts with **test first**:

1. Paste a domain or full URL.
2. Click **Test**.
3. Review classifier observation (including unknown/unavailable reliability), learned verdict, manual override, effective action, and resolution path.
4. Then choose **Force block**, **Force allow**, or **Restore automatic**.

Testing does not create a manual override. Saving does. Existing custom allow/block/redirect rules still win; the test result shows that conflict.

When learning is disabled, Test may still show the classifier observation, but the effective action follows the unknown policy so the preview matches live DNS.

## Tests

```sh
npx tsx test/test_domain_decisions.ts
npx tsx web/test/test_domain_decision_ui.ts
```

Covered cases include URL normalization, override priority, learned routes, concurrent classifier dedupe, profile/fingerprint isolation, cache invalidation, NXDOMAIN ambiguity, unavailable classifier, auth/CSRF/RBAC denial, fail-closed store errors, and the test-first UI state machine.

## Remaining caveats

- No live NextDNS endpoint was available; classification is proven with synthetic packets.
- Learning remains off until an operator configures a usable classifier.
- Historical config-load fail-open after a total profile DB miss is unchanged; public DoH authorization and the new decision store still fail closed.
- Other UI locales fall back to English for the new strings except zh-TW and zh-CN.
