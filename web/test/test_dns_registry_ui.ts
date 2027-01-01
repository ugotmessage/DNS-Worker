import assert from "node:assert/strict";
import {
  entryName,
  refsOf,
  selectableAllowResolvers,
  selectableTeachers
} from "../src/views/DnsManagementView/utils/dnsRegistryUi";
import type { DnsRegistryView } from "../src/services/dnsRegistry";
import type { ProfileSettings } from "../src/views/SettingsView/types";

const entry = (id: string, name: string, kind: "nextdns" | "doh") => ({
  id,
  name,
  masked_url: name,
  kind,
  account_group: "default",
  enabled: true,
  builtin: id.startsWith("builtin:"),
  health_status: "healthy",
  last_check_at: null,
  last_success_at: null,
  last_reason: null,
  usage_month: 0,
  references: [],
  reference_count: 0
});
const registry: DnsRegistryView = {
  entries: [entry("teacher-1", "Main NextDNS", "nextdns"), entry("teacher-2", "Backup NextDNS", "nextdns"), entry("custom-doh", "Custom DoH", "doh")],
  builtins: [entry("builtin:google-doh", "Google", "doh"), entry("builtin:cloudflare-doh", "Cloudflare", "doh")],
  groups: [],
  telegram: { enabled: false, chat_id: "", token_configured: false }
};
const settings = {} as ProfileSettings;
assert.deepEqual(refsOf(settings).allow_resolver_ids, ["builtin:google-doh", "builtin:cloudflare-doh"]);
assert.equal(entryName(registry, "teacher-1"), "Main NextDNS");
assert.equal(entryName(null, "builtin:google-doh"), "builtin:google-doh");
assert.deepEqual(selectableAllowResolvers(registry).map((e) => e.id), ["custom-doh", "builtin:google-doh", "builtin:cloudflare-doh"]);
assert.deepEqual(
  selectableTeachers(registry, { teacher_ids: ["teacher-1"], allow_resolver_ids: [] }).map((e) => e.id),
  ["teacher-2"]
);
console.log("PASS dns registry ui");
