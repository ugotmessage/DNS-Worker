import assert from "node:assert/strict";
import { nextDnsUpstream } from "../web/src/utils/nextdns";
assert.equal(nextDnsUpstream("abcdef"), "https://dns.nextdns.io/abcdef");
assert.equal(nextDnsUpstream("  AB12CD  "), "https://dns.nextdns.io/ab12cd");
for (const invalid of ["", "abc", "abcdefg", "zzzzzz", "abcdef/other", "https://dns.nextdns.io/abcdef", "abcdef?x=1"]) {
  assert.equal(nextDnsUpstream(invalid), null);
}
console.log("NextDNS setup helper: passed");
