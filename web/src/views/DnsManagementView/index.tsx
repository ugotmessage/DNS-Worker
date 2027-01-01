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
import { PAGE_CONTAINER_STANDARD } from "../../constants/layout";
import { useIsMobile } from "../../hooks/useIsMobile";
import { useStickyHeaderTitle } from "../../layouts/HeaderTitleContext";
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
} from "../../services/dnsRegistry";

export interface DnsManagementViewProps {
  toasterRef?: React.RefObject<OverlayToaster | null>;
  onSavingChange?: (saving: boolean) => void;
}

export function healthLabel(status: string, t: (key: string, fallback: string) => string): { text: string; intent: Intent } {
  switch (status) {
    case "healthy": return { text: t("dnsManagement.healthy", "Healthy"), intent: Intent.SUCCESS };
    case "reachable": return { text: t("dnsManagement.reachable", "Reachable · filtering unverified"), intent: Intent.WARNING };
    case "filter_failed": return { text: t("dnsManagement.filterFailed", "Filtering failed"), intent: Intent.DANGER };
    case "unavailable": return { text: t("dnsManagement.unavailable", "Unavailable"), intent: Intent.DANGER };
    case "disabled": return { text: t("dnsManagement.disabled", "Disabled"), intent: Intent.NONE };
    default: return { text: t("dnsManagement.unknown", "Not checked yet"), intent: Intent.NONE };
  }
}

function formatTime(ts: number | null): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString();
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
  const [group, setGroup] = useState(entry.account_group);
  const [busy, setBusy] = useState(false);
  useEffect(() => { setName(entry.name); setGroup(entry.account_group); }, [entry.name, entry.account_group]);
  const health = healthLabel(entry.health_status, t);

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      onChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="border-t border-gray-200 py-3 dark:border-gray-700">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <span
          aria-hidden
          className={clsx(
            "inline-block h-2.5 w-2.5 shrink-0 rounded-full",
            health.intent === Intent.SUCCESS && "bg-green-500",
            health.intent === Intent.WARNING && "bg-amber-500",
            health.intent === Intent.DANGER && "bg-red-500",
            health.intent === Intent.NONE && "bg-gray-400"
          )}
        />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="break-words">{entry.name}</strong>
            <Tag minimal round>{entry.kind === "nextdns" ? "NextDNS" : entry.kind.toUpperCase()}</Tag>
            {entry.builtin && <Tag minimal round intent={Intent.PRIMARY}>{t("dnsManagement.builtin", "Built-in · read-only")}</Tag>}
            {!entry.enabled && <Tag minimal round>{t("dnsManagement.disabled", "Disabled")}</Tag>}
          </div>
          <div className="bp6-text-muted break-all text-sm">
            {entry.masked_url} · {health.text}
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
              label={t("dnsManagement.accountGroup", "Account group")}
              helperText={t("dnsManagement.accountGroupHelp", "Entries in the same group share one NextDNS account quota.")}
            >
              <InputGroup value={group} onChange={(e) => setGroup(e.target.value)} />
            </FormGroup>
            <div className="bp6-text-muted text-sm md:col-span-2">
              {t("dnsManagement.lastCheck", "Last check")}: {formatTime(entry.last_check_at)}
              {" · "}{t("dnsManagement.lastSuccess", "Last success")}: {formatTime(entry.last_success_at)}
              {entry.last_reason && entry.last_reason !== "ok" ? ` · ${entry.last_reason}` : ""}
            </div>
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
                onClick={() => void run(() => updateDnsEntry(entry.id, { name, account_group: group }))}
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

export const DnsManagementView: React.FC<DnsManagementViewProps> = ({ toasterRef, onSavingChange }) => {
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
      setTelegramEnabled(view.telegram.enabled);
      setChatId(view.telegram.chat_id);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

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

  const healthyCount = data?.entries.filter((e) => e.health_status === "healthy").length || 0;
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
        : `${result.entry.name} · ${healthLabel(result.entry.health_status, t).text}`);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setAdding(false);
      onSavingChange?.(false);
    }
  };

  const saveGroup = async () => {
    setError(null);
    try {
      await updateDnsGroup(groupName, {
        health: blockDomain.trim() || allowDomain.trim()
          ? {
              expected_block_domain: blockDomain.trim(),
              expected_allow_domain: allowDomain.trim(),
              primary_interval_sec: primaryInterval,
              backup_interval_sec: backupInterval
            }
          : null,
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
    <div className={clsx(PAGE_CONTAINER_STANDARD, "mx-auto space-y-6 pb-20", isMobile ? "p-0" : "px-8")}>
      <div>
        <h2 ref={headerTitleRef} className="bp6-heading m-0">{t("dnsManagement.title", "DNS 管理")}</h2>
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
          <div className="text-2xl font-bold">{healthyCount}</div>
          <div className="bp6-text-muted text-sm">{t("dnsManagement.healthy", "Healthy")}</div>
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
              <div className="grid gap-3 md:grid-cols-2">
                <FormGroup label={t("dnsManagement.blockDomain", "Hostname that must be blocked")}>
                  <InputGroup value={blockDomain} placeholder="ads.example" onChange={(e) => setBlockDomain(e.target.value)} />
                </FormGroup>
                <FormGroup label={t("dnsManagement.allowDomain", "Hostname that must resolve")}>
                  <InputGroup value={allowDomain} placeholder="example.com" onChange={(e) => setAllowDomain(e.target.value)} />
                </FormGroup>
                <FormGroup label={t("dnsManagement.primaryInterval", "Primary check interval")}>
                  <HTMLSelect
                    value={String(primaryInterval)}
                    options={[300, 900, 1800, 3600].map((sec) => ({ label: `${sec / 60} min`, value: String(sec) }))}
                    onChange={(e) => setPrimaryInterval(Number(e.target.value))}
                  />
                </FormGroup>
                <FormGroup label={t("dnsManagement.backupInterval", "Backup check interval")}>
                  <HTMLSelect
                    value={String(backupInterval)}
                    options={[900, 1800, 3600, 7200].map((sec) => ({ label: `${sec / 60} min`, value: String(sec) }))}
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
