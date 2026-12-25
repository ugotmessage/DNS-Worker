# Untyped error responses and Safari downloads — 2026-12-25

The user reported that only Safari downloaded the management homepage. Header-only
origin diagnostics observed some 403 responses with no Content-Type. No URLs, IPs,
cookies, tokens or response bodies were recorded. Other normal asset/API responses
had explicit JavaScript/JSON MIME types.

The actual deployed Bun runtime reproduced `new Response('Access denied',
{status:403}).headers.get('Content-Type') === null`. The Node HTTP adapter manually
copies Fetch headers and streams the body; it did not supply a MIME type for those
errors. This is a concrete response-format defect and a plausible cause of the
Safari behavior, rather than proof that all homepage responses were binary.

## Active mitigation

Both WEB edges now preserve existing error MIME types, supplying text/plain only
when no type exists. This uses the installed OpenResty headers-more filter and is
restricted to the management server and error statuses; public DNS routing,
origin/JWT authentication, status codes and normal HTML/JSON/JS are preserved.

```nginx
# http context
map $sent_http_content_type $nsx7_safe_error_type {
    "" "text/plain; charset=utf-8";
    default $sent_http_content_type;
}
# inside the protected management server
more_set_headers -s '400 401 403 404 405 429 500 502 503 504'
    'Content-Type: $nsx7_safe_error_type';
```

The [isolated Nginx fixture](../../test/fixtures/nginx_untyped_errors.conf) verified
an untyped403 becomes text/plain, explicit JSON403 remains application/json, and
HTML200 remains text/html. It ran only on container loopback with synthetic bodies
and was stopped after verification. Production Nginx validation/reloads and edge
synchronization passed. A direct protected-origin request returns403 with explicit
text/plain after the mitigation. Temporary header-only logging was disabled.

## Source fix

The HTTP adapter now supplies text/plain for a missing error MIME header only when
there is a body. It preserves explicit MIME types, empty responses, statuses and
body bytes. `test/test_http_error_mime.ts` uses actual loopback HTTP and passed on
Node and Bun; TypeScript validation passed. The test is included in security CI.

This source change is recorded for the next backend image. The production backend
image was not rebuilt or restarted during this incident; the active mitigation is
the edge rule above. No claim is made that the source fix is already inside the
running image. Existing DNS profiles and credentials are unchanged.

## Remaining verification

The user was asked to retry Safari after the mitigation. End-to-end Safari success
has not yet been confirmed. If it displays403 instead of downloading, verify a fresh
Cloudflare Access sign-in; do not bypass Access or relax JWT checks. Do not conclude
that Safari's cache or a stale session caused the issue without a fresh-session test.
