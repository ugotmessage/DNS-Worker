import assert from "node:assert/strict";
import {
  CHECK_INTERVAL_OPTIONS_SEC,
  connectivityStatus,
  entryName,
  filteringStatus,
  lastReasonKey,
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
  check_interval_sec: null,
  effective_check_interval_sec: 3600,
  health_block_domain: null,
  health_allow_domain: null,
  filter_check_source: null,
  filter_check_block_domain: null,
  filter_check_allow_domain: null,
  filter_check_last_probed: null,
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
    assert.equal(unknownPolicyLabel(t, option.value), option.label,
      `${name} unknown policy ${option.value}`);
    assert.ok(!/\b(BLOCK|FAIL|DEFAULT|ALLOW)\b/.test(option.label),
      `${name} unknown option leaks raw enum: ${option.label}`);
    assert.ok(!option.label.includes("失敗關閉") && !option.label.includes("失败关闭")
      && !option.label.toLowerCase().includes("fail closed"),
      `${name} unknown option uses jargon: ${option.label}`);
    assert.ok(!option.label.includes("照預設政策") && !option.label.includes("按默认政策")
      && !option.label.toLowerCase().includes("default policy"),
      `${name} unknown option must not couple to the default policy: ${option.label}`);
  }
  assert.deepEqual(unknownPolicyOptions(t).map((o) => o.value),
    ["BLOCK", "FAIL", "ALLOW"], `${name} unknown policy has three options`);
  assert.equal(unknownPolicyLabel(t, "DEFAULT"), unknownPolicyOptions(t)[2].label,
    `${name} legacy DEFAULT shows as the allow option`);
  for (const key of ["dnsManagement.unknownAllow", "dnsManagement.unknownPolicyHelp"]) {
    assert.ok(lookup(data, key), `${name} missing ${key}`);
  }
  assert.ok(!lookup(data, "dnsManagement.unknownPolicyHelp")!.includes("照預設政策")
    && !lookup(data, "dnsManagement.unknownPolicyHelp")!.includes("按默认政策"),
    `${name} unknown policy help must not mention following the default policy`);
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
  rules: ["rules.title", "filtering.title", "dnsManagement.flowLearnedVerdicts", "settings.pauseFilteringTitle"],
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
// Local-rules node explains all three sources in priority order, with
// counts; link text is the destination page title verbatim (Park
// 2027-01-01: external lists were invisible in the flow).
assert.ok(!settingsIndex.includes("flowRulesLink") && !settingsIndex.includes("flowFilterLink"),
  "old open-link summary fields are gone");
for (const key of [
  "dnsManagement.flowLocalSourcesHelp", "dnsManagement.flowCustomRulesHelp",
  "dnsManagement.flowExternalListsHelp", "dnsManagement.flowLearnedHelp",
  "dnsManagement.flowCustomRulesCount", "dnsManagement.flowExternalListsCount",
  "dnsManagement.flowLearnedCount"
]) {
  assert.ok(settingsIndex.includes(`"${key}"`), `rules panel uses ${key}`);
  for (const { name, data } of locales) {
    assert.ok(lookup(data, key), `${name} missing ${key}`);
  }
}
// The three local-source entries open modals over the flow instead of
// navigating away (Park 2027-01-02: linked pages had no way back).
// Entry text == modal title verbatim for all three.
for (const [modal, titleKey] of [["rules", "rules.title"], ["lists", "filtering.title"], ["decision", "rules.decision.title"]]) {
  assert.ok(settingsIndex.includes(`modal: "${modal}"`), `flow panel has the ${modal} modal entry`);
  assert.ok(settingsIndex.includes(`linkText: t("${titleKey}"`), `${modal} entry text is its modal title key`);
}
assert.ok(settingsIndex.includes("<Dialog") && settingsIndex.includes("flow-source-dialog"),
  "flow renders the source modal dialog");
assert.ok(settingsIndex.includes("canOutsideClickClose") && settingsIndex.includes("canEscapeKeyClose"),
  "modal closes on backdrop click and Escape");
assert.ok(settingsIndex.includes("closeSourceModal") && settingsIndex.includes("refreshLocalCounts"),
  "closing the modal refreshes the node summary counts");
assert.ok(!settingsIndex.includes("/rules#") && !settingsIndex.includes("/filter`") && !settingsIndex.includes("react-router-dom"),
  "flow panel no longer navigates away to rules/filter pages");
assert.ok(settingsIndex.includes("<CustomRulesSection embedded") &&
  settingsIndex.includes("<ExternalListsSection embedded") &&
  settingsIndex.includes("<DomainDecisionCard embedded"),
  "modals reuse the shared sections, not copies");
// DNS Management opens in a modal from both flow panels that used to
// link away to /dns (Park 2027-01-02: same no-way-back problem).
// Entry text == modal title verbatim (dnsManagement.title both sides).
const dnsRefsPanel = read("../src/views/SettingsView/components/DnsRefsPanel.tsx");
assert.ok(!dnsRefsPanel.includes('to="/dns"') && !dnsRefsPanel.includes("react-router-dom") &&
  !dnsRefsPanel.includes("manageInRegistry"),
  "flow panels no longer navigate away to /dns");
assert.equal(dnsRefsPanel.split('text={t("dnsManagement.title"').length - 1, 2,
  "both panels carry the DNS Management modal entry with the modal title text");
assert.ok(settingsIndex.includes('title={t("dnsManagement.title"'),
  "DNS modal title is the same key as the entry text");
assert.ok(settingsIndex.includes("<DnsManagementSection embedded"),
  "DNS modal reuses the shared section, not a copy");
assert.ok(settingsIndex.includes("closeDnsModal") && settingsIndex.includes("refreshRegistry") &&
  settingsIndex.includes("onRegistryChange={handleRegistryChange}"),
  "closing the DNS modal refreshes the registry behind the flow options");
const dnsManagementSection = read("../src/views/DnsManagementView/components/DnsManagementSection.tsx");
assert.ok(dnsManagementSection.includes("embedded") && dnsManagementSection.includes("onRegistryChange?.(view)"),
  "shared DNS section hides its page heading when embedded and reports registry changes");
const dnsManagementView = read("../src/views/DnsManagementView/index.tsx");
assert.ok(dnsManagementView.includes("<DnsManagementSection {...props} />"),
  "/dns route page renders the same shared section as the modal");
for (const { name, data } of locales) {
  assert.equal(lookup(data, "dnsManagement.manageInRegistry"), undefined,
    `${name} dead navigate-away copy is gone`);
}
const customRulesSection = read("../src/views/RulesView/components/CustomRulesSection.tsx");
const externalListsSection = read("../src/views/FilteringView/components/ExternalListsSection.tsx");
assert.ok(customRulesSection.includes("onCountChange") && externalListsSection.includes("onEnabledCountChange"),
  "shared sections report counts back to the flow summary");
const filteringView = read("../src/views/FilteringView/index.tsx");
assert.ok(filteringView.includes("<ExternalListsSection") && !filteringView.includes("AddListCard"),
  "filter route page renders the same shared section");
// External lists and rules live only behind the flow panel: no sidebar
// entries (routes stay), on desktop or mobile (same menu component).
const sidebarMenu = read("../src/layouts/sidebar/SidebarNavMenu.tsx");
assert.ok(!sidebarMenu.includes('"nav.filter"') && !sidebarMenu.includes('id: "filter"'),
  "sidebar must not list external lists; the flow panel is the only entry");
assert.ok(!sidebarMenu.includes('"nav.rules"') && !sidebarMenu.includes('id: "rules"'),
  "sidebar must not list rules; the flow panel is the only entry");
const pageMeta = read("../src/hooks/usePageMeta.ts");
assert.ok(pageMeta.includes('t("rules.title")') && !pageMeta.includes('"nav.rules"'),
  "rules page title comes from the destination page title, not the removed nav label");
// Direct-URL anchors on the rules page still land on the matching
// section even though the flow itself opens modals now.
const rulesView = read("../src/views/RulesView/index.tsx");
assert.ok(rulesView.includes('id="custom-rules"') && rulesView.includes('id="domain-decision"'),
  "rules page exposes both anchor sections");
assert.ok(rulesView.includes("location.hash") && rulesView.includes("scrollIntoView"),
  "rules page scrolls the anchored section into view");
assert.ok(rulesView.includes("<CustomRulesSection") && rulesView.includes("<DomainDecisionCard"),
  "rules route page renders the same shared sections as the modals");
assert.ok(lookup(locales[1].data, "dnsManagement.flowExternalListsHelp")!.includes("不用問 DNS 過濾"),
  "zh-TW external lists help explains local blocking saves filtering quota");
assert.ok(settingsIndex.includes("learned_total"), "learned count uses the real total, not a list length");
console.log("PASS flow naming consistency");

// --- Generic DNS-filtering terminology + split status (Park 2027-01-01) ---
for (const { name, data } of locales) {
  const dns = JSON.stringify(data.dnsManagement);
  assert.ok(!dns.includes("老師") && !dns.includes("老师") && !dns.includes("(teacher)"),
    `${name} must not use the teacher metaphor in user-visible strings`);
  for (const key of [
    "dnsManagement.flowTeacher", "dnsManagement.teacherOrder", "dnsManagement.teacherEnabled",
    "dnsManagement.learning", "dnsManagement.unknownPolicy", "dnsManagement.addTeacher",
    "dnsManagement.connectivity", "dnsManagement.filteringCapability", "dnsManagement.checkInterval",
    "dnsManagement.filterTestDomains", "dnsManagement.filterBlockDomain", "dnsManagement.filterAllowDomain",
    "dnsManagement.filterCheckSourceAuto", "dnsManagement.filterCheckSourceManual",
    "dnsManagement.filterCheckTitle", "dnsManagement.filterCheckHelp",
    "dnsManagement.filterCheckAutoBlockDomain", "dnsManagement.filterManualOverride",
    "dnsManagement.filterCheckLastProbedBlock", "dnsManagement.filterCheckLastProbedBoth",
    "dnsManagement.autoFailoverPending", "dnsManagement.reasonExpectedAllowBlocked",
    "dnsManagement.dnsUrl", "dnsManagement.dnsUrlHelp",
    "dnsManagement.errorUrlAlreadyExists", "dnsManagement.errorUrlKindConflictFiltering",
    "dnsManagement.errorUrlKindConflictAllowResolver",
    "dnsManagement.intervalNone", "dnsManagement.intervalInherit", "dnsManagement.lastCheck"
  ]) {
    assert.ok(lookup(data, key), `${name} missing ${key}`);
  }
}
assert.ok(lookup(locales[1].data, "dnsManagement.flowTeacher")!.includes("DNS 過濾"));
assert.ok(lookup(locales[1].data, "dnsManagement.teacherHelp")!.includes("目前支援的過濾服務是 NextDNS"));
assert.ok(lookup(locales[0].data, "dnsManagement.flowTeacher")!.includes("DNS filtering"));

// Connectivity vs filtering are separate facts.
const statusEntry = (patch: Record<string, unknown>) => ({
  kind: "nextdns", enabled: true, health_status: "reachable",
  last_check_at: 1000, health_block_domain: null, health_allow_domain: null,
  filter_check_source: null, ...patch
}) as never;
assert.equal(connectivityStatus(statusEntry({})), "ok");
assert.equal(filteringStatus(statusEntry({})), "unverified_no_domains");
assert.equal(filteringStatus(statusEntry({
  health_status: "healthy", health_block_domain: "ads.test", health_allow_domain: "ok.test"
})), "verified");
assert.equal(filteringStatus(statusEntry({ health_status: "filter_failed" })), "failed");
// Auto-verified entries read as verified; reachable with a pinned auto
// source means domains exist now and the next merged round verifies.
assert.equal(filteringStatus(statusEntry({
  health_status: "healthy", filter_check_source: "auto"
})), "verified");
assert.equal(filteringStatus(statusEntry({ filter_check_source: "auto" })), "unverified_stale");
assert.equal(connectivityStatus(statusEntry({ health_status: "filter_failed" })), "ok");
assert.equal(connectivityStatus(statusEntry({ health_status: "unavailable" })), "down");
assert.equal(filteringStatus(statusEntry({ health_status: "unavailable" })), "unverified_down");
assert.equal(connectivityStatus(statusEntry({ health_status: "unknown", last_check_at: null })), "not_checked");
assert.equal(filteringStatus(statusEntry({ kind: "doh", health_status: "healthy" })), "not_applicable");
assert.equal(lastReasonKey("filtering_unverified"), "dnsManagement.reasonFilteringUnverified");
assert.equal(lastReasonKey("expected_allow_blocked"), "dnsManagement.reasonExpectedAllowBlocked");
// Manual block domain alone is enough; allow side is optional.
assert.equal(filteringStatus(statusEntry({ health_block_domain: "ads.test" })), "unverified_stale");
assert.equal(lastReasonKey("rcode_2"), "dnsManagement.reasonGeneric");
assert.deepEqual([...CHECK_INTERVAL_OPTIONS_SEC], [300, 900, 1800, 3600, 10800, 0]);

// List row shows both statuses, last check and interval; edit area carries
// the test-domain fields and interval select under the same names.
const dnsView = read("../src/views/DnsManagementView/components/DnsManagementSection.tsx");
for (const key of [
  "dnsManagement.connectivity", "dnsManagement.filteringCapability", "dnsManagement.lastCheck",
  "dnsManagement.checkInterval", "dnsManagement.filterCheckTitle", "dnsManagement.filterCheckHelp",
  "dnsManagement.filterCheckAutoBlockDomain", "dnsManagement.filterManualOverride",
  "dnsManagement.filterBlockDomain", "dnsManagement.filterAllowDomain", "dnsManagement.checkNow",
  "dnsManagement.dnsUrl", "dnsManagement.filterCheckLastProbedBlock",
  "dnsManagement.filterCheckLastProbedBoth"
]) {
  assert.ok(dnsView.includes(`"${key}"`), `DnsManagementSection uses ${key}`);
}
assert.ok(!dnsView.includes("entry.last_reason}"), "raw last_reason enum must not be displayed");
assert.ok(dnsView.includes("relativeTime(entry.last_check_at"), "list row shows relative last-check time");
console.log("PASS generic filtering terminology and split status");

// --- System picks its own test question (Park 2027-01-01): manual test
// domains are an advanced override, never presented as required setup,
// and routine checks probe only the blocked domain. ---
for (const { name, data } of locales) {
  const dns = JSON.stringify(data.dnsManagement);
  for (const banned of [
    "手動設定測試網域", "手动设置测试域名", "set test domains manually",
    "仍需要手動測試網域", "仍需要手动测试域名", "still needs manual test domains",
    "請到 DNS 管理", "请到 DNS 管理"
  ]) {
    assert.ok(!dns.includes(banned), `${name} must not imply manual test domains are required: ${banned}`);
  }
}
assert.equal(lookup(locales[1].data, "dnsManagement.filterManualOverride"),
  "進階：手動指定（不填就自動）");
assert.ok(lookup(locales[1].data, "dnsManagement.filterCheckHelp")!.includes("只問封鎖網域一次"));
assert.ok(lookup(locales[1].data, "dnsManagement.filterCheckHelp")!.includes("不用設定"));
// One shared question per account: copy must say every filtering entry
// shares it, and "no verdicts" wording is about the whole account,
// never about a single entry lacking its own question.
assert.ok(lookup(locales[1].data, "dnsManagement.filterCheckHelp")!.includes("所有 DNS 過濾共用同一題"));
assert.ok(lookup(locales[1].data, "dnsManagement.filterCheckAutoBlockDomain")!.includes("共用同一題"));
assert.ok(lookup(locales[0].data, "dnsManagement.filterCheckHelp")!.includes("shares it"));
for (const key of [
  "dnsManagement.filteringUnverifiedNoDomains", "dnsManagement.reasonFilteringUnverified",
  "dnsManagement.filterCheckNoDomainYet", "dnsManagement.autoFailoverPending"
]) {
  assert.ok(lookup(locales[1].data, key)!.includes("這個帳號"), `${key} scopes no-verdicts to the account`);
  assert.ok(lookup(locales[0].data, key)!.toLowerCase().includes("this account"), `${key} scopes no-verdicts to the account (en)`);
}
assert.ok(lookup(locales[1].data, "dnsManagement.autoFailoverPending")!.includes("不用設定任何東西"));
const refsPanel = read("../src/views/SettingsView/components/DnsRefsPanel.tsx");
assert.ok(refsPanel.includes("autoFailoverReady"), "failover warning keyed on auto test domain");
assert.ok(!refsPanel.includes("healthDomainsMissing"), "no manual-setup warning in refs panel");
console.log("PASS system-picked test question copy");

// --- Simplified stats presentation (Park 2027-01-02): no big estimate
// card or long on-screen explanations; percentage is a top metric card,
// projection lives in the per-URL visits table, detail in tooltips. ---
const analyticsView = read("../src/views/AnalyticsView/index.tsx");
const metricCards = read("../src/views/AnalyticsView/components/AnalyticsMetricCards.tsx");
const infoTip = read("../src/views/AnalyticsView/components/InfoTip.tsx");
for (const banned of ["estimateTitle", "estimateNote", "usageUsed", "unknownHandling"]) {
  assert.ok(!analyticsView.includes(banned), `big estimate card copy removed: ${banned}`);
  for (const { name, data } of locales) {
    assert.equal(lookup(data, `analytics.${banned}`), undefined, `${name} drops analytics.${banned}`);
  }
}
assert.ok(metricCards.includes("askedRatio"), "asked percentage is a top metric card");
assert.ok(metricCards.includes("InfoTip"), "metric card detail lives in tooltip");
assert.ok(metricCards.includes("legacySplit"), "legacy rows labelled separately in tooltip");
assert.ok(analyticsView.includes("usage.perUrl"), "per-URL projection joins visits table");
assert.ok(analyticsView.includes("usageTotal"), "visits table has a total row");
assert.ok(analyticsView.includes("ProjectedCell"), "projected column rendered per URL");
assert.ok(!analyticsView.includes("nextdnsQuotaLearning"), "long quota note off screen");
for (const handler of ["onMouseEnter", "onClick", "onFocus"]) {
  assert.ok(infoTip.includes(handler), `tooltip opens via ${handler}`);
}
for (const key of ["analytics.askedTip", "analytics.legacySplit", "analytics.projectedTip", "analytics.usageTotal"]) {
  for (const { name, data } of locales) {
    assert.ok(lookup(data, key), `${name} has ${key}`);
  }
}
console.log("PASS simplified stats presentation");
