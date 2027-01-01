import assert from "node:assert/strict";
import { hostnameOnly, validateFailoverDraft, type FailoverDraft } from "../src/views/SettingsView/utils/nextdnsFailoverUi";

function baseDraft(extra: Partial<FailoverDraft> = {}): FailoverDraft {
  return {
    endpoints: [
      { id: "primary", name: "Home", url: "https://dns.nextdns.io/abc123", enabled: true, order: 0, account_group: "acct-a" },
      { id: "backup", name: "Spare", url: "https://dns.nextdns.io/def456", enabled: true, order: 1, account_group: "acct-a" },
    ],
    expected_block_domain: "ads.example",
    expected_allow_domain: "ok.example",
    primary_interval_sec: 900,
    backup_interval_sec: 3600,
    monthly_budget: "",
    auto_failover_on_threshold: false,
    designated_backup_id: "",
    telegram_enabled: false,
    telegram_chat_id: "",
    ...extra,
  };
}

function run() {
  assert.equal(validateFailoverDraft(baseDraft()), null);
  assert.equal(validateFailoverDraft(baseDraft({
    endpoints: [{ id: "primary", name: "Home", url: "https://classifier.example.test/dns-query", enabled: true, order: 0, account_group: "acct-a" }],
  })), "nextdns_host_required");
  assert.equal(validateFailoverDraft(baseDraft({ expected_block_domain: "https://ads.example/path" })), "invalid_health_domains");
  assert.equal(validateFailoverDraft(baseDraft({ expected_allow_domain: "ads.example" })), "health_domains_must_differ");
  assert.equal(validateFailoverDraft(baseDraft({ auto_failover_on_threshold: true })), "designated_backup_required");
  assert.equal(hostnameOnly("https://Ads.Example/path?q=1"), "ads.example");
  console.log("PASS nextdns failover UI validation");
}

run();
