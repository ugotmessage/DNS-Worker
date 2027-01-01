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

// --- Flow naming consistency (Park: node name, summary and panel controls
// must use the same words, or the setting cannot be found) ---
import { readFileSync } from "node:fs";
import {
  blockModeLabel,
  blockModeOptions,
  unknownPolicyLabel,
  unknownPolicyOptions
} from "../src/views/SettingsView/components/flowLabels";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
const locales = ["en-US", "zh-TW", "zh-CN"].map((name) => ({
  name,
  data: JSON.parse(read(`../src/i18n/locales/${name}.json`))
}));
const lookup = (data: any, key: string) =>
  key.split(".").reduce((node, part) => node?.[part], data) as string | undefined;

for (const { name, data } of locales) {
  const t = (key: string, fallback: string) => lookup(data, key) || fallback;
  // Every node title key exists in all three locales.
  for (const key of [
    "dnsManagement.flowQuery", "dnsManagement.flowCache", "dnsManagement.flowRules",
    "dnsManagement.flowTeacher", "dnsManagement.flowAllow", "dnsManagement.flowResponse",
    "dnsManagement.flowBlock", "dnsManagement.flowOther",
    "dnsManagement.teacherOrder", "dnsManagement.profileName", "dnsManagement.ttlEnabledCount"
  ]) {
    assert.ok(lookup(data, key), `${name} missing ${key}`);
  }
  // Summary values are the exact option texts, never raw enum values.
  for (const option of blockModeOptions(t)) {
    assert.equal(blockModeLabel(t, option.value), option.label, `${name} block mode ${option.value}`);
    assert.ok(!option.label.includes("NULL_IP") && !option.label.includes("CUSTOM_IP"),
      `${name} block option leaks raw enum: ${option.label}`);
  }
  for (const option of unknownPolicyOptions(t)) {
    assert.equal(unknownPolicyLabel(t, option.value), option.label, `${name} unknown policy ${option.value}`);
    assert.ok(!/\b(BLOCK|FAIL)\b/.test(option.label),
      `${name} unknown option leaks raw enum: ${option.label}`);
  }
  assert.equal(unknownPolicyOptions(t).length, 2, `${name} unknown policy stays two options`);
}

// Panel heading is the selected node's title, rendered from the same data.
const settingsIndex = read("../src/views/SettingsView/index.tsx");
assert.ok(settingsIndex.includes("data-flow-panel-title"), "panel heading marker exists");
assert.ok(
  settingsIndex.includes("[...flowNodes, ...branchNodes].find((node) => node.id === selectedNode)?.title"),
  "panel heading reuses the node title verbatim"
);
// Summaries never interpolate raw enum settings.
assert.ok(!settingsIndex.includes("settings.block_mode ||"), "summary must not show raw block_mode");
assert.ok(!settingsIndex.includes("defaultPolicyTitle"), "summary must not use the old card title as a field name");

// Each summary field key is also a control/heading label key in its panel.
const panelSources: Record<string, string> = {
  query: settingsIndex,
  rules: settingsIndex + read("../src/views/SettingsView/components/PauseFilteringCard.tsx"),
  teacher: read("../src/views/SettingsView/components/DnsRefsPanel.tsx"),
  allow: read("../src/views/SettingsView/components/DnsRefsPanel.tsx"),
  response:
    read("../src/views/SettingsView/components/AdvancedEcsCard.tsx") +
    read("../src/views/SettingsView/components/BestEffortEchCard.tsx") +
    read("../src/views/SettingsView/components/TtlOverrideCard.tsx"),
  block: read("../src/views/SettingsView/components/DefaultPolicyCard.tsx"),
  other:
    read("../src/views/SettingsView/components/LogRetentionCard.tsx") +
    read("../src/views/SettingsView/components/LocalRetentionCard.tsx") +
    read("../src/views/SettingsView/components/DnsTestCard.tsx") +
    read("../src/views/SettingsView/components/ProfileDangerZone.tsx")
};
const summaryFields: Record<string, string[]> = {
  query: ["dnsManagement.profileName"],
  rules: ["dnsManagement.flowRulesLink", "dnsManagement.flowFilterLink", "settings.pauseFilteringTitle"],
  teacher: ["dnsManagement.teacherOrder", "dnsManagement.teacherEnabled", "dnsManagement.learning"],
  allow: ["dnsManagement.primaryResolver", "dnsManagement.backupResolver", "dnsManagement.generalUpstream"],
  response: ["settings.sendEcs", "settings.enableEch", "settings.ttlOverrideTitle"],
  block: ["settings.onNoMatch", "settings.blockModeTitle", "dnsManagement.unknownPolicy"],
  other: ["settings.retentionDuration", "settings.localRetentionTitle", "settings.testToolTitle", "settings.dangerZone"]
};
for (const [node, keys] of Object.entries(summaryFields)) {
  for (const key of keys) {
    assert.ok(settingsIndex.includes(`"${key}"`), `summary for ${node} uses ${key}`);
    assert.ok(panelSources[node].includes(`"${key}"`), `panel for ${node} has same-name control ${key}`);
    for (const { name, data } of locales) {
      assert.ok(lookup(data, key), `${name} missing summary/control label ${key}`);
    }
  }
}
// "When the teacher has no answer" lives in the block panel, not the teacher panel.
assert.ok(panelSources.block.includes('"dnsManagement.unknownPolicy"'));
assert.ok(!panelSources.teacher.includes("unknownPolicy"), "teacher panel must not keep the moved control");
assert.equal(settingsIndex.split("${unknownLabel}").length - 1, 1, "only the block summary mentions the moved control");
console.log("PASS flow naming consistency");
