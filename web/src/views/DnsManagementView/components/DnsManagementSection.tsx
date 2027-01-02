import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Button,
  Callout,
  Card,
  Collapse,
  Elevation,
  FormGroup,
  HTMLSelect,
  InputGroup,
  Intent,
  Spinner,
  Switch,
  Tag,
  type OverlayToaster
} from "@blueprintjs/core";
import { useTranslation } from "react-i18next";
import { clsx } from "clsx";
import { PAGE_CONTAINER_STANDARD } from "../../../constants/layout";
import { useIsMobile } from "../../../hooks/useIsMobile";
import { useStickyHeaderTitle } from "../../../layouts/HeaderTitleContext";
import {
  CHECK_INTERVAL_OPTIONS_SEC,
  connectivityStatus,
  filteringStatus,
  lastReasonKey
} from "../utils/dnsRegistryUi";
import {
  addDnsEntry,
  checkDnsEntry,
  deleteDnsEntry,
  getDnsRegistry,
  testDnsTelegram,
  updateDnsEntry,
  updateDnsGroup,
  updateDnsTelegram,
  type DnsRegistryEntryView,
  type DnsRegistryView
} from "../../../services/dnsRegistry";

export interface DnsManagementSectionProps {
  toasterRef?: React.RefObject<OverlayToaster | null>;
  onSavingChange?: (saving: boolean) => void;
  /** Inside a modal: hide the page heading (the modal title carries it). */
  embedded?: boolean;
  /** Reports the freshest registry so the settings flow options stay current. */
  onRegistryChange?: (view: DnsRegistryView) => void;
}

interface Translate {
  (key: string, fallback: string): string;
  (key: string, fallback: string, options: Record<string, unknown>): string;
}


/** Plain-words text for known registry API error codes. */
function registryErrorText(code: string, t: Translate): string {
  const known: Record<string, string> = {
    dns_url_already_exists: t("dnsManagement.errorUrlAlreadyExists", "Another DNS entry already uses this address."),
    dns_url_kind_conflict_filtering: t("dnsManagement.errorUrlKindConflictFiltering", "This entry is referenced as DNS filtering, so the new address must also be a filtering service. Remove the reference first, or keep the same type."),
    dns_url_kind_conflict_allow_resolver: t("dnsManagement.errorUrlKindConflictAllowResolver", "This entry is referenced for DNS resolution after allow, so the new address must not be a filtering service. Remove the reference first, or keep the same type."),
    invalid_dns_url: t("dnsManagement.errorInvalidUrl", "This DNS address is not valid."),
    unsafe_dns_url: t("dnsManagement.errorInvalidUrl", "This DNS address is not valid.")
  };
  return known[code] || code;
}

/** Connectivity label, e.g. "Connectivity: OK". Always shown separately from filtering. */
export function connectivityLabel(entry: DnsRegistryEntryView, t: Translate): { text: string; intent: Intent } {
  const status = connectivityStatus(entry);
  const value =
    status === "ok" ? t("dnsManagement.connectivityOk", "OK")
    : status === "down" ? t("dnsManagement.connectivityDown", "Unreachable")
    : status === "disabled" ? t("dnsManagement.disabled", "Disabled")
    : t("dnsManagement.connectivityNotChecked", "Not checked yet");
  return {
    text: `${t("dnsManagement.connectivity", "Connectivity")}: ${value}`,
    intent: status === "ok" ? Intent.SUCCESS : status === "down" ? Intent.DANGER : Intent.NONE
  };
}

/** Filtering-capability label, e.g. "Filtering: Unverified (no test domains set)". */
export function filteringLabel(entry: DnsRegistryEntryView, t: Translate): { text: string; intent: Intent } {
  const status = filteringStatus(entry);
  const value =
    status === "verified" ? t("dnsManagement.filteringVerified", "Verified OK")
    : status === "failed" ? t("dnsManagement.filterFailed", "Filtering failed")
    : status === "not_applicable" ? t("dnsManagement.filteringNotApplicable", "Not applicable (no filtering)")
    : status === "disabled" ? t("dnsManagement.disabled", "Disabled")
    : status === "unverified_down" ? t("dnsManagement.filteringUnverifiedDown", "Unverified (unreachable, cannot verify)")
    : status === "unverified_not_checked" ? t("dnsManagement.filteringUnverifiedNotChecked", "Unverified (not checked yet)")
    : status === "unverified_stale" ? t("dnsManagement.filteringUnverifiedStale", "Unverified (check again to verify)")
    : t("dnsManagement.filteringUnverifiedNoDomains", "Unverified (this account has no learned verdicts yet to pick a test domain from; it will check automatically once verdicts accumulate)");
  const source =
    (status === "verified" || status === "failed") && entry.filter_check_source === "auto"
      ? ` · ${t("dnsManagement.filterCheckSourceAuto", "auto (learned-verdict domains)")}`
      : (status === "verified" || status === "failed") && entry.filter_check_source === "manual"
        ? ` · ${t("dnsManagement.filterCheckSourceManual", "manual test domains")}`
        : "";
  return {
    text: `${t("dnsManagement.filteringCapability", "Filtering")}: ${value}${source}`,
    intent:
      status === "verified" ? Intent.SUCCESS
      : status === "failed" ? Intent.DANGER
      : status === "not_applicable" || status === "disabled" ? Intent.NONE
      : Intent.WARNING
  };
}

/** Plain-words check interval, e.g. "Every 15 minutes" / "No periodic check". */
export function intervalLabel(sec: number | null, t: Translate): string {
  if (sec === null) return t("dnsManagement.intervalBuiltin", "No periodic check (built-in, read-only)");
  if (sec === 0) return t("dnsManagement.intervalNone", "No periodic check");
  return t("dnsManagement.intervalEveryMinutes", "Every {{count}} minutes", { count: Math.round(sec / 60) });
}

function formatTime(ts: number | null): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString();
}

function relativeTime(ts: number | null, t: Translate): string {
  if (!ts) return t("dnsManagement.connectivityNotChecked", "Not checked yet");
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (diff < 60) return t("dnsManagement.justNow", "just now");
  if (diff < 3600) return t("dnsManagement.minutesAgo", "{{count}} min ago", { count: Math.floor(diff / 60) });
  if (diff < 86400) return t("dnsManagement.hoursAgo", "{{count}} h ago", { count: Math.floor(diff / 3600) });
  return t("dnsManagement.daysAgo", "{{count}} d ago", { count: Math.floor(diff / 86400) });
}

const EntryRow: React.FC<{
  entry: DnsRegistryEntryView;
  expanded: boolean;
  onToggle: () => void;
  onChanged: () => void;
  setError: (message: string | null) => void;
}> = ({ entry, expanded, onToggle, onChanged, setError }) => {
  const { t } = useTranslation();
  const [name, setName] = useState(entry.name);
  const [url, setUrl] = useState(entry.url || "");
  const [group, setGroup] = useState(entry.account_group);
  const [interval, setInterval] = useState<string>(
    entry.check_interval_sec === null ? "inherit" : String(entry.check_interval_sec)
  );
  const [blockDomain, setBlockDomain] = useState(entry.health_block_domain || "");
  const [allowDomain, setAllowDomain] = useState(entry.health_allow_domain || "");
  const [manualOverrideOpen, setManualOverrideOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setName(entry.name);
    setUrl(entry.url || "");
    setGroup(entry.account_group);
    setInterval(entry.check_interval_sec === null ? "inherit" : String(entry.check_interval_sec));
    setBlockDomain(entry.health_block_domain || "");
    setAllowDomain(entry.health_allow_domain || "");
  }, [entry.name, entry.url, entry.account_group, entry.check_interval_sec, entry.health_block_domain, entry.health_allow_domain]);

  const connectivity = connectivityLabel(entry, t);
  const filtering = filteringLabel(entry, t);
  const dotIntent =
    connectivity.intent === Intent.DANGER || filtering.intent === Intent.DANGER ? Intent.DANGER
    : filtering.intent === Intent.WARNING ? Intent.WARNING
    : connectivity.intent === Intent.SUCCESS ? Intent.SUCCESS
    : Intent.NONE;
  const reasonKey = lastReasonKey(entry.last_reason);
  const isFiltering = entry.kind === "nextdns";
  const domainsChanged =
    blockDomain.trim() !== (entry.health_block_domain || "") ||
    allowDomain.trim() !== (entry.health_allow_domain || "");

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      onChanged();
    } catch (e) {
      setError(registryErrorText(e instanceof Error ? e.message : String(e), t));
    } finally {
      setBusy(false);
    }
  };

  const save = () => run(() => updateDnsEntry(entry.id, {
    name,
    ...(url.trim() !== (entry.url || "") ? { url: url.trim() } : {}),
    account_group: group,
    check_interval_sec: interval === "inherit" ? null : Number(interval),
    // Only send test domains when they changed: saving them re-checks
    // immediately on the server, which should not happen on every rename.
    ...(isFiltering && domainsChanged
      ? { health_block_domain: blockDomain.trim(), health_allow_domain: allowDomain.trim() }
      : {})
  }));

  return (
    <div className="border-t border-gray-200 py-3 dark:border-gray-700">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <span
          aria-hidden
          className={clsx(
            "inline-block h-2.5 w-2.5 shrink-0 rounded-full",
            dotIntent === Intent.SUCCESS && "bg-green-500",
            dotIntent === Intent.WARNING && "bg-amber-500",
            dotIntent === Intent.DANGER && "bg-red-500",
            dotIntent === Intent.NONE && "bg-gray-400"
          )}
        />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="break-words">{entry.name}</strong>
            <Tag minimal round>{entry.kind === "nextdns" ? "NextDNS" : entry.kind.toUpperCase()}</Tag>
            {entry.builtin && <Tag minimal round intent={Intent.PRIMARY}>{t("dnsManagement.builtin", "Built-in · read-only")}</Tag>}
            {!entry.enabled && <Tag minimal round>{t("dnsManagement.disabled", "Disabled")}</Tag>}
          </div>
          <div className="bp6-text-muted break-words text-sm">
            {entry.masked_url} · {connectivity.text} · {filtering.text}
            {" · "}{t("dnsManagement.lastCheck", "Last check")}:{" "}
            <span title={formatTime(entry.last_check_at)}>{relativeTime(entry.last_check_at, t)}</span>
            {" · "}{t("dnsManagement.checkInterval", "Check interval")}: {intervalLabel(entry.effective_check_interval_sec, t)}
            {!entry.builtin && entry.check_interval_sec === null && entry.effective_check_interval_sec !== null
              ? ` (${t("dnsManagement.intervalInheritedSuffix", "account group default")})`
              : ""}
            {" · "}{t("dnsManagement.usageMonth", "This month")} {entry.usage_month.toLocaleString()}
            {" · "}{t("dnsManagement.referencedBy", "Referenced by")} {entry.reference_count}
            {entry.references.length > 0 && ` (${entry.references.map((r) => r.profile_name).join(", ")})`}
          </div>
        </div>
        {!entry.builtin && (
          <Button
            small
            minimal
            icon={expanded ? "chevron-up" : "chevron-down"}
            text={expanded ? t("common.collapse", "Collapse") : t("dnsManagement.edit", "Edit")}
            aria-expanded={expanded}
            onClick={onToggle}
          />
        )}
      </div>
      {!entry.builtin && (
        <Collapse isOpen={expanded}>
          <div className="grid gap-3 pt-3 md:grid-cols-2">
            <FormGroup label={t("dnsManagement.name", "Name")}>
              <InputGroup value={name} onChange={(e) => setName(e.target.value)} />
            </FormGroup>
            <FormGroup
              label={t("dnsManagement.dnsUrl", "DNS address")}
              helperText={t("dnsManagement.dnsUrlHelp", "NextDNS URL, 6-character NextDNS ID, or any DoH / DoT / classic DNS address. Saving re-checks immediately.")}
            >
              <InputGroup value={url} placeholder="https://dns.nextdns.io/xxxxxx" onChange={(e) => setUrl(e.target.value)} />
            </FormGroup>
            <FormGroup
              label={t("dnsManagement.accountGroup", "Account group")}
              helperText={t("dnsManagement.accountGroupHelp", "Entries in the same group share one filtering account quota and the same filtering test domains.")}
            >
              <InputGroup value={group} onChange={(e) => setGroup(e.target.value)} />
            </FormGroup>
            <FormGroup label={t("dnsManagement.checkInterval", "Check interval")}>
              <HTMLSelect
                value={interval}
                options={[
                  {
                    label: t("dnsManagement.intervalInherit", "Account group default (currently {{label}})", {
                      label: intervalLabel(entry.effective_check_interval_sec, t)
                    }),
                    value: "inherit"
                  },
                  ...CHECK_INTERVAL_OPTIONS_SEC.map((sec) => ({
                    label: intervalLabel(sec, t),
                    value: String(sec)
                  }))
                ]}
                onChange={(e) => setInterval(e.target.value)}
              />
            </FormGroup>
            <div className="bp6-text-muted self-end pb-2 text-sm">
              {connectivity.text} · {filtering.text}
              <br />
              {t("dnsManagement.lastCheck", "Last check")}:{" "}
              <span title={formatTime(entry.last_check_at)}>{relativeTime(entry.last_check_at, t)}</span>
              {" · "}{t("dnsManagement.lastSuccess", "Last success")}: {formatTime(entry.last_success_at)}
              {reasonKey ? <><br />{t(reasonKey, "")}</> : null}
            </div>
            {isFiltering && (
              <section className="grid gap-2 md:col-span-2">
                <div className="text-sm font-medium">{t("dnsManagement.filterCheckTitle", "Filtering check")}</div>
                <p className="bp6-text-muted m-0 text-sm">
                  {t("dnsManagement.filterCheckHelp", "The system picks one test question from this account's learned verdicts and every DNS filtering entry shares it — nothing to set up. Each routine check asks only the blocked domain: a blocked answer proves connectivity and filtering at once. The allowed domain is checked at first setup, when a result is abnormal, and on manual checks.")}
                </p>
                {entry.filter_check_block_domain ? (
                  <p className="bp6-text-muted m-0 text-sm">
                    {entry.filter_check_source === "manual"
                      ? t("dnsManagement.filterCheckManualBlockDomain", "Manually specified blocked domain: {{domain}}", { domain: entry.filter_check_block_domain })
                      : t("dnsManagement.filterCheckAutoBlockDomain", "System-picked blocked domain: {{domain}} (shared by every DNS filtering entry)", { domain: entry.filter_check_block_domain })}
                  </p>
                ) : (
                  <p className="bp6-text-muted m-0 text-sm">
                    {t("dnsManagement.filterCheckNoDomainYet", "This account has no learned verdicts yet to pick a test domain from; filtering will be verified automatically once verdicts accumulate.")}
                  </p>
                )}
                {entry.filter_check_block_domain && entry.filter_check_last_probed && (
                  <p className="bp6-text-muted m-0 text-sm">
                    {entry.filter_check_last_probed === "both" && entry.filter_check_allow_domain
                      ? t("dnsManagement.filterCheckLastProbedBoth", "Last check probed: blocked {{block}} / allowed {{allow}}", {
                          block: entry.filter_check_block_domain,
                          allow: entry.filter_check_allow_domain
                        })
                      : t("dnsManagement.filterCheckLastProbedBlock", "Last check probed: blocked {{block}} only", {
                          block: entry.filter_check_block_domain
                        })}
                  </p>
                )}
                <div>
                  <Button
                    small
                    minimal
                    icon={manualOverrideOpen ? "chevron-up" : "chevron-down"}
                    aria-expanded={manualOverrideOpen}
                    text={t("dnsManagement.filterManualOverride", "Advanced: specify manually (leave empty for automatic)")}
                    onClick={() => setManualOverrideOpen(!manualOverrideOpen)}
                  />
                </div>
                <Collapse isOpen={manualOverrideOpen}>
                  <div className="grid gap-3">
                    <p className="bp6-text-muted m-0 text-sm">
                      {t("dnsManagement.filterTestDomainsHelp", "Manual override only: filled-in domains take priority, empty sides are picked automatically. Filling only the allowed domain pairs it with the system-picked blocked domain. Shared by every filtering entry in account group \"{{group}}\". Saving re-checks immediately.", { group: entry.account_group })}
                    </p>
                    <div className="grid gap-3 md:grid-cols-2">
                      <FormGroup label={t("dnsManagement.filterBlockDomain", "Domain that should be blocked")}>
                        <InputGroup value={blockDomain} placeholder="ads.example" onChange={(e) => setBlockDomain(e.target.value)} />
                      </FormGroup>
                      <FormGroup label={t("dnsManagement.filterAllowDomain", "Domain that should be allowed")}>
                        <InputGroup value={allowDomain} placeholder="example.com" onChange={(e) => setAllowDomain(e.target.value)} />
                      </FormGroup>
                    </div>
                  </div>
                </Collapse>
              </section>
            )}
            <div className="flex flex-wrap items-center gap-2 md:col-span-2">
              <Switch
                checked={entry.enabled}
                label={t("dnsManagement.enabled", "Enabled")}
                onChange={(e) => void run(() => updateDnsEntry(entry.id, { enabled: e.currentTarget.checked }))}
              />
              <Button
                intent={Intent.PRIMARY}
                loading={busy}
                text={t("common.save", "Save")}
                onClick={() => void save()}
              />
              <Button
                loading={busy}
                text={t("dnsManagement.checkNow", "Check now")}
                onClick={() => void run(() => checkDnsEntry(entry.id))}
              />
              <Button
                intent={Intent.DANGER}
                minimal
                loading={busy}
                disabled={entry.reference_count > 0}
                title={entry.reference_count > 0
                  ? t("dnsManagement.deleteReferenced", "Still referenced by a profile; remove the reference first.")
                  : undefined}
                text={t("common.delete", "Delete")}
                onClick={() => void run(() => deleteDnsEntry(entry.id))}
              />
              {entry.reference_count > 0 && (
                <span className="bp6-text-muted text-sm">
                  {t("dnsManagement.deleteReferenced", "Still referenced by a profile; remove the reference first.")}
                </span>
              )}
            </div>
          </div>
        </Collapse>
      )}
    </div>
  );
};

/**
 * DNS registry management: my DNS, built-in DNS, advanced group/Telegram.
 * Shared verbatim by the /dns route page and the settings-flow modal.
 */
export const DnsManagementSection: React.FC<DnsManagementSectionProps> = ({ toasterRef, onSavingChange, embedded = false, onRegistryChange }) => {
  const { t } = useTranslation();
  const isMobile = useIsMobile();
  const headerTitleRef = useStickyHeaderTitle<HTMLHeadingElement>(t("dnsManagement.title", "DNS 管理"));
  const [data, setData] = useState<DnsRegistryView | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [input, setInput] = useState("");
  const [adding, setAdding] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);

  // Advanced group/telegram form state
  const [groupName, setGroupName] = useState("default");
  const [blockDomain, setBlockDomain] = useState("");
  const [allowDomain, setAllowDomain] = useState("");
  const [primaryInterval, setPrimaryInterval] = useState(900);
  const [backupInterval, setBackupInterval] = useState(3600);
  const [budget, setBudget] = useState("");
  const [autoFailover, setAutoFailover] = useState(false);
  const [designatedBackup, setDesignatedBackup] = useState("");
  const [telegramEnabled, setTelegramEnabled] = useState(false);
  const [chatId, setChatId] = useState("");
  const [botToken, setBotToken] = useState("");

  const load = useCallback(async () => {
    try {
      const view = await getDnsRegistry();
      setData(view);
      onRegistryChange?.(view);
      setTelegramEnabled(view.telegram.enabled);
      setChatId(view.telegram.chat_id);
    } catch (e) {
      setError(registryErrorText(e instanceof Error ? e.message : String(e), t));
    } finally {
      setLoading(false);
    }
  }, [t, onRegistryChange]);

  useEffect(() => { void load(); }, [load]);

  const groupNames = useMemo(() => {
    const names = new Set<string>(["default"]);
    data?.entries.forEach((e) => names.add(e.account_group));
    data?.groups.forEach((g) => names.add(g.account_group));
    return [...names];
  }, [data]);

  useEffect(() => {
    const group = data?.groups.find((g) => g.account_group === groupName);
    setBlockDomain(group?.health_block_domain || "");
    setAllowDomain(group?.health_allow_domain || "");
    setPrimaryInterval(group?.primary_interval_sec || 900);
    setBackupInterval(group?.backup_interval_sec || 3600);
    setBudget(group?.monthly_budget ? String(group.monthly_budget) : "");
    setAutoFailover(Boolean(group?.auto_failover_on_threshold));
    setDesignatedBackup(group?.designated_backup_id || "");
  }, [data, groupName]);

  const connectivityOkCount = data?.entries.filter((e) => connectivityStatus(e) === "ok").length || 0;
  const totalUsage = data?.entries.reduce((sum, e) => sum + e.usage_month, 0) || 0;

  const add = async () => {
    if (!input.trim()) return;
    setAdding(true);
    setError(null);
    setNotice(null);
    onSavingChange?.(true);
    try {
      const result = await addDnsEntry({ url: input.trim() });
      setInput("");
      setNotice(result.existed
        ? t("dnsManagement.alreadyExists", "That DNS is already in the registry.")
        : `${result.entry.name} · ${connectivityLabel(result.entry, t).text} · ${filteringLabel(result.entry, t).text}`);
      await load();
    } catch (e) {
      setError(registryErrorText(e instanceof Error ? e.message : String(e), t));
    } finally {
      setAdding(false);
      onSavingChange?.(false);
    }
  };

  const saveGroup = async () => {
    setError(null);
    try {
      await updateDnsGroup(groupName, {
        health: {
          expected_block_domain: blockDomain.trim(),
          expected_allow_domain: allowDomain.trim(),
          primary_interval_sec: primaryInterval,
          backup_interval_sec: backupInterval
        },
        quota: {
          monthly_budget: budget.trim() ? Number(budget) : undefined,
          auto_failover_on_threshold: autoFailover,
          designated_backup_id: designatedBackup || undefined,
          alert_threshold: 0.8
        }
      });
      toasterRef?.current?.show({ message: t("common.saveSuccess", "Saved"), intent: Intent.SUCCESS, icon: "tick" });
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const saveTelegram = async () => {
    setError(null);
    try {
      await updateDnsTelegram({
        enabled: telegramEnabled,
        chat_id: chatId.trim(),
        bot_token: botToken.trim() || undefined
      });
      setBotToken("");
      toasterRef?.current?.show({ message: t("common.saveSuccess", "Saved"), intent: Intent.SUCCESS, icon: "tick" });
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  if (loading) {
    return <div className="flex justify-center p-20"><Spinner /></div>;
  }

  return (
    <div className={embedded ? "space-y-6" : clsx(PAGE_CONTAINER_STANDARD, "mx-auto space-y-6 pb-20", isMobile ? "p-0" : "px-8")}>
      <div>
        {!embedded && <h2 ref={headerTitleRef} className="bp6-heading m-0">{t("dnsManagement.title", "DNS 管理")}</h2>}
        <p className="bp6-text-muted mt-1">
          {t("dnsManagement.subtitle", "Every DNS lives here once. Profiles only reference entries from this list.")}
        </p>
      </div>

      <div className="grid grid-cols-3 gap-3">
        <Card elevation={Elevation.ONE} className="dark:border-gray-800 dark:bg-gray-900">
          <div className="text-2xl font-bold">{data?.entries.length || 0}</div>
          <div className="bp6-text-muted text-sm">{t("dnsManagement.myDns", "My DNS")}</div>
        </Card>
        <Card elevation={Elevation.ONE} className="dark:border-gray-800 dark:bg-gray-900">
          <div className="text-2xl font-bold">{connectivityOkCount}</div>
          <div className="bp6-text-muted text-sm">{t("dnsManagement.connectivityOkCount", "Connectivity OK")}</div>
        </Card>
        <Card elevation={Elevation.ONE} className="dark:border-gray-800 dark:bg-gray-900">
          <div className="text-2xl font-bold">{totalUsage.toLocaleString()}</div>
          <div className="bp6-text-muted text-sm">{t("dnsManagement.usageMonth", "This month")}</div>
        </Card>
      </div>

      {error && <Callout intent={Intent.DANGER}>{error}</Callout>}
      {notice && <Callout intent={Intent.SUCCESS}>{notice}</Callout>}

      <Card elevation={Elevation.ONE} className="dark:border-gray-800 dark:bg-gray-900">
        <h3 className="bp6-heading m-0 mb-1">{t("dnsManagement.myDns", "My DNS")}</h3>
        <p className="bp6-text-muted mt-0 text-sm">
          {t("dnsManagement.addHelp", "Paste a NextDNS URL, a 6-character NextDNS ID, or any DoH / DoT / classic DNS address. It is checked immediately; the name is generated for you.")}
        </p>
        <div className="flex flex-col gap-2 sm:flex-row">
          <InputGroup
            className="flex-1"
            value={input}
            placeholder="https://dns.nextdns.io/xxxxxx"
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") void add(); }}
          />
          <Button
            intent={Intent.PRIMARY}
            loading={adding}
            disabled={!input.trim()}
            text={t("dnsManagement.addAndCheck", "Add and check")}
            onClick={() => void add()}
          />
        </div>
        {data?.entries.length === 0 && (
          <p className="bp6-text-muted mt-3 text-sm">
            {t("dnsManagement.empty", "No DNS yet. Add your first NextDNS link above.")}
          </p>
        )}
        {data?.entries.map((entry) => (
          <EntryRow
            key={entry.id}
            entry={entry}
            expanded={expandedId === entry.id}
            onToggle={() => setExpandedId(expandedId === entry.id ? null : entry.id)}
            onChanged={() => void load()}
            setError={setError}
          />
        ))}
      </Card>

      <Card elevation={Elevation.ONE} className="dark:border-gray-800 dark:bg-gray-900">
        <h3 className="bp6-heading m-0 mb-1">{t("dnsManagement.builtinDns", "Built-in DNS")}</h3>
        <p className="bp6-text-muted mt-0 text-sm">
          {t("dnsManagement.builtinHelp", "System presets, read-only. Profiles can reference them like any other entry.")}
        </p>
        {data?.builtins.map((entry) => (
          <EntryRow
            key={entry.id}
            entry={entry}
            expanded={false}
            onToggle={() => {}}
            onChanged={() => void load()}
            setError={setError}
          />
        ))}
      </Card>

      <Card elevation={Elevation.ONE} className="dark:border-gray-800 dark:bg-gray-900">
        <Button
          minimal
          icon={advancedOpen ? "chevron-up" : "chevron-down"}
          aria-expanded={advancedOpen}
          text={t("dnsManagement.advanced", "Advanced: health checks, quota, Telegram")}
          onClick={() => setAdvancedOpen(!advancedOpen)}
        />
        <Collapse isOpen={advancedOpen}>
          <div className="grid gap-4 pt-4">
            <section className="grid gap-3">
              <h4 className="bp6-heading m-0">{t("dnsManagement.groupPolicy", "Account group policy")}</h4>
              <FormGroup label={t("dnsManagement.accountGroup", "Account group")}>
                <HTMLSelect
                  value={groupName}
                  options={groupNames.map((name) => ({ label: name, value: name }))}
                  onChange={(e) => setGroupName(e.target.value)}
                />
              </FormGroup>
              <p className="bp6-text-muted m-0 text-sm">
                {t("dnsManagement.groupIntervalHelp", "These are only defaults for entries whose check interval is set to the account group default.")}
              </p>
              <p className="bp6-text-muted m-0 text-sm">
                {t("dnsManagement.filterManualOverride", "Advanced: specify manually (leave empty for automatic)")}
                {" — "}
                {t("dnsManagement.groupManualDomainsHelp", "The system picks test domains automatically; these fields only override that for this account group.")}
              </p>
              <div className="grid gap-3 md:grid-cols-2">
                <FormGroup label={t("dnsManagement.filterBlockDomain", "Domain that should be blocked")}>
                  <InputGroup value={blockDomain} placeholder="ads.example" onChange={(e) => setBlockDomain(e.target.value)} />
                </FormGroup>
                <FormGroup label={t("dnsManagement.filterAllowDomain", "Domain that should be allowed")}>
                  <InputGroup value={allowDomain} placeholder="example.com" onChange={(e) => setAllowDomain(e.target.value)} />
                </FormGroup>
                <FormGroup label={t("dnsManagement.primaryInterval", "Default check interval when this is the first filtering entry")}>
                  <HTMLSelect
                    value={String(primaryInterval)}
                    options={[...new Set([300, 900, 1800, 3600, 10800, primaryInterval])].sort((a, b) => a - b).map((sec) => ({ label: intervalLabel(sec, t), value: String(sec) }))}
                    onChange={(e) => setPrimaryInterval(Number(e.target.value))}
                  />
                </FormGroup>
                <FormGroup label={t("dnsManagement.backupInterval", "Default check interval for other entries")}>
                  <HTMLSelect
                    value={String(backupInterval)}
                    options={[...new Set([900, 1800, 3600, 7200, 10800, backupInterval])].sort((a, b) => a - b).map((sec) => ({ label: intervalLabel(sec, t), value: String(sec) }))}
                    onChange={(e) => setBackupInterval(Number(e.target.value))}
                  />
                </FormGroup>
                <FormGroup label={t("dnsManagement.monthlyBudget", "Optional monthly query budget")}>
                  <InputGroup value={budget} onChange={(e) => setBudget(e.target.value)} />
                </FormGroup>
                <FormGroup label={t("dnsManagement.designatedBackup", "Verified backup for budget failover")}>
                  <HTMLSelect
                    value={designatedBackup}
                    options={[
                      { label: t("dnsManagement.none", "None"), value: "" },
                      ...(data?.entries.filter((e) => e.kind === "nextdns").map((e) => ({ label: e.name, value: e.id })) || [])
                    ]}
                    onChange={(e) => setDesignatedBackup(e.target.value)}
                  />
                </FormGroup>
              </div>
              <Switch
                checked={autoFailover}
                label={t("dnsManagement.autoQuota", "Fail over when the configured budget is reached")}
                onChange={(e) => setAutoFailover(e.currentTarget.checked)}
              />
              <div>
                <Button intent={Intent.PRIMARY} text={t("common.save", "Save")} onClick={() => void saveGroup()} />
              </div>
            </section>
            <section className="grid gap-3 border-t border-gray-200 pt-4 dark:border-gray-700">
              <h4 className="bp6-heading m-0">Telegram</h4>
              <Switch
                checked={telegramEnabled}
                label={t("dnsManagement.telegramEnable", "Send Telegram alerts")}
                onChange={(e) => setTelegramEnabled(e.currentTarget.checked)}
              />
              <div className="grid gap-3 md:grid-cols-2">
                <FormGroup label="Telegram Chat ID">
                  <InputGroup value={chatId} onChange={(e) => setChatId(e.target.value)} />
                </FormGroup>
                <FormGroup
                  label="Telegram Bot Token"
                  helperText={data?.telegram.token_configured
                    ? t("dnsManagement.tokenConfigured", "A token is stored on the server. Leave blank to keep it.")
                    : t("dnsManagement.tokenHelp", "Stored on the server and never shown again.")}
                >
                  <InputGroup type="password" value={botToken} onChange={(e) => setBotToken(e.target.value)} />
                </FormGroup>
              </div>
              <div className="flex flex-wrap gap-2">
                <Button intent={Intent.PRIMARY} text={t("common.save", "Save")} onClick={() => void saveTelegram()} />
                <Button
                  text={t("dnsManagement.telegramTest", "Send Telegram test")}
                  disabled={!data?.telegram.token_configured || !data?.telegram.chat_id}
                  onClick={() => void testDnsTelegram()
                    .then(() => toasterRef?.current?.show({ message: t("dnsManagement.telegramSent", "Test message sent."), intent: Intent.SUCCESS, icon: "tick" }))
                    .catch((e) => setError(e instanceof Error ? e.message : String(e)))}
                />
              </div>
            </section>
          </div>
        </Collapse>
      </Card>
    </div>
  );
};
