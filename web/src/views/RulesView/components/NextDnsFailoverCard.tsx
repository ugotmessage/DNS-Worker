import React, { useCallback, useEffect, useState } from "react";
import {
  Button,
  Callout,
  Card,
  Elevation,
  FormGroup,
  HTMLSelect,
  InputGroup,
  Intent,
  Spinner,
  Switch,
} from "@blueprintjs/core";
import { useTranslation } from "react-i18next";
import {
  checkNextDnsFailover,
  clearNextDnsLearned,
  getNextDnsFailover,
  testNextDnsTelegram,
  updateNextDnsFailover,
  type NextDnsFailoverConfig,
} from "../../../services";
import { hostnameOnly, validateFailoverDraft, type FailoverEndpointDraft } from "../utils/nextdnsFailoverUi";

export const NextDnsFailoverCard: React.FC<{ profileId: string }> = ({ profileId }) => {
  const { t } = useTranslation();
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [telegramTestStatus, setTelegramTestStatus] = useState<"idle" | "sending" | "sent" | "failed">("idle");
  const [config, setConfig] = useState<NextDnsFailoverConfig | null>(null);
  const [endpoints, setEndpoints] = useState<FailoverEndpointDraft[]>([]);
  const [blockDomain, setBlockDomain] = useState("");
  const [allowDomain, setAllowDomain] = useState("");
  const [primaryInterval, setPrimaryInterval] = useState(900);
  const [backupInterval, setBackupInterval] = useState(3600);
  const [monthlyBudget, setMonthlyBudget] = useState("");
  const [autoQuotaFailover, setAutoQuotaFailover] = useState(false);
  const [designatedBackup, setDesignatedBackup] = useState("");
  const [telegramEnabled, setTelegramEnabled] = useState(false);
  const [chatId, setChatId] = useState("");
  const [botToken, setBotToken] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getNextDnsFailover(profileId);
      setConfig(data);
      setEndpoints(data.endpoints || []);
      setBlockDomain(data.health?.expected_block_domain || "");
      setAllowDomain(data.health?.expected_allow_domain || "");
      setPrimaryInterval(data.health?.primary_interval_sec || 900);
      setBackupInterval(data.health?.backup_interval_sec || 3600);
      setMonthlyBudget(data.quota?.monthly_budget ? String(data.quota.monthly_budget) : "");
      setAutoQuotaFailover(Boolean(data.quota?.auto_failover_on_threshold));
      setDesignatedBackup(data.quota?.designated_backup_id || "");
      setTelegramEnabled(Boolean(data.telegram?.enabled));
      setChatId(data.telegram?.chat_id || "");
      setBotToken("");
      setTelegramTestStatus("idle");
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : t("rules.failover.loadFailed", "Failed to load NextDNS failover settings"));
    } finally {
      setLoading(false);
    }
  }, [profileId, t]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async () => {
    const draftError = validateFailoverDraft({
      endpoints,
      expected_block_domain: hostnameOnly(blockDomain),
      expected_allow_domain: hostnameOnly(allowDomain),
      primary_interval_sec: primaryInterval,
      backup_interval_sec: backupInterval,
      monthly_budget: monthlyBudget,
      auto_failover_on_threshold: autoQuotaFailover,
      designated_backup_id: designatedBackup,
      telegram_enabled: telegramEnabled,
      telegram_chat_id: chatId,
    });
    if (draftError) {
      setError(t(`rules.failover.errors.${draftError}`, draftError));
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await updateNextDnsFailover(profileId, {
        endpoints: endpoints.map((row, index) => ({ ...row, order: index, url: row.url.trim(), name: row.name.trim() })),
        health: (endpoints.filter((row) => row.enabled).length > 1 || blockDomain.trim() || allowDomain.trim())
          ? {
              expected_block_domain: hostnameOnly(blockDomain),
              expected_allow_domain: hostnameOnly(allowDomain),
              primary_interval_sec: primaryInterval,
              backup_interval_sec: backupInterval,
            }
          : undefined,
        quota: {
          monthly_budget: monthlyBudget.trim() ? Number(monthlyBudget) : undefined,
          auto_failover_on_threshold: autoQuotaFailover,
          designated_backup_id: designatedBackup || undefined,
          alert_threshold: 0.8,
        },
        telegram: { enabled: telegramEnabled, chat_id: chatId.trim() },
        telegram_bot_token: botToken.trim() || undefined,
      });
      await load();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : t("rules.failover.saveFailed", "Failed to save NextDNS failover settings"));
    } finally {
      setSaving(false);
    }
  };

  const moveSource = (index: number, direction: -1 | 1) => {
    setEndpoints((rows) => {
      const target = index + direction;
      if (target < 0 || target >= rows.length) return rows;
      const next = [...rows];
      [next[index], next[target]] = [next[target], next[index]];
      return next;
    });
  };

  const telegramDraftChanged = Boolean(botToken.trim()) ||
    chatId.trim() !== (config?.telegram.chat_id || "") ||
    telegramEnabled !== Boolean(config?.telegram.enabled);

  const sendTelegramTest = async () => {
    setTelegramTestStatus("sending");
    try {
      await testNextDnsTelegram(profileId);
      setTelegramTestStatus("sent");
    } catch {
      setTelegramTestStatus("failed");
    }
  };

  return (
    <Card elevation={Elevation.ONE} className="mb-8 p-6">
      <h2 className="bp6-heading m-0 mb-2">{t("rules.failover.title", "NextDNS sources and failover")}</h2>
      <p className="bp6-text-muted mt-0 mb-4">
        {t(
          "rules.failover.subtitle",
          "Add named NextDNS links, verify filtering with two hostnames, and keep backups ready. URLs stay on this form."
        )}
      </p>
      {loading ? (
        <div className="flex items-center gap-2 mb-4">
          <Spinner size={16} />
          <span>{t("common.loading", "Loading...")}</span>
        </div>
      ) : (
        <div className="grid gap-4">
          <section className="grid gap-3">
            <h3 className="bp6-heading m-0">{t("rules.failover.sourcesHeading", "NextDNS sources")}</h3>
            {endpoints.map((endpoint, index) => (
              <div key={endpoint.id} className="grid gap-2 rounded border border-gray-200 p-3 dark:border-gray-700 md:grid-cols-2">
                <div className="flex flex-wrap items-center justify-between gap-2 md:col-span-2">
                  <strong>{index === endpoints.findIndex((row) => row.enabled)
                    ? t("rules.failover.primarySource", "Primary")
                    : endpoint.enabled ? t("rules.failover.backupSource", "Backup") : t("rules.failover.inactiveSource", "Disabled")}</strong>
                  <div className="flex gap-2">
                    <Button small disabled={index === 0} onClick={() => moveSource(index, -1)} text={t("rules.failover.moveUp", "Move up")} />
                    <Button small disabled={index === endpoints.length - 1} onClick={() => moveSource(index, 1)} text={t("rules.failover.moveDown", "Move down")} />
                  </div>
                </div>
                <FormGroup label={t("rules.failover.sourceName", "Source name")}>
                  <InputGroup value={endpoint.name} onChange={(e) => {
                    const next = [...endpoints];
                    next[index] = { ...endpoint, name: e.target.value };
                    setEndpoints(next);
                  }} />
                </FormGroup>
                <FormGroup label={t("rules.failover.sourceUrl", "NextDNS DoH URL")}>
                  <InputGroup value={endpoint.url} onChange={(e) => {
                    const next = [...endpoints];
                    next[index] = { ...endpoint, url: e.target.value };
                    setEndpoints(next);
                  }} placeholder="https://dns.nextdns.io/xxxxxx" />
                </FormGroup>
                <FormGroup label={t("rules.failover.accountGroup", "Account group")}>
                  <InputGroup value={endpoint.account_group} onChange={(e) => {
                    const next = [...endpoints];
                    next[index] = { ...endpoint, account_group: e.target.value };
                    setEndpoints(next);
                  }} />
                </FormGroup>
                <div className="flex items-center gap-4">
                  <Switch
                    checked={endpoint.enabled}
                    label={t("rules.failover.enabled", "Enabled")}
                    onChange={(e) => {
                      const next = [...endpoints];
                      next[index] = { ...endpoint, enabled: e.currentTarget.checked };
                      setEndpoints(next);
                    }}
                  />
                  <Button
                    text={t("rules.failover.remove", "Remove")}
                    onClick={() => setEndpoints(endpoints.filter((row) => row.id !== endpoint.id))}
                  />
                </div>
              </div>
            ))}
            <div>
              <Button
                text={t("rules.failover.addSource", "Add NextDNS source")}
                onClick={() => setEndpoints([
                  ...endpoints,
                  {
                    id: `ep${Date.now().toString(36)}`,
                    name: `NextDNS ${endpoints.length + 1}`,
                    url: "",
                    enabled: true,
                    order: endpoints.length,
                    account_group: "default",
                  },
                ])}
              />
            </div>
          </section>
          <section className="grid gap-2 border-t border-gray-200 pt-4 dark:border-gray-700">
            <h3 className="bp6-heading m-0">{t("rules.failover.healthHeading", "Filtering checks and failover")}</h3>
            <FormGroup label={t("rules.failover.blockDomain", "Hostname that must be blocked")}>
              <InputGroup value={blockDomain} onChange={(e) => setBlockDomain(e.target.value)} placeholder="ads.example" />
            </FormGroup>
            <FormGroup label={t("rules.failover.allowDomain", "Hostname that must resolve")}>
              <InputGroup value={allowDomain} onChange={(e) => setAllowDomain(e.target.value)} placeholder="example.com" />
            </FormGroup>
            <div className="grid gap-2 md:grid-cols-2">
              <FormGroup label={t("rules.failover.primaryInterval", "Primary check interval (seconds)")}>
                <InputGroup value={String(primaryInterval)} onChange={(e) => setPrimaryInterval(Number(e.target.value) || 0)} />
              </FormGroup>
              <FormGroup label={t("rules.failover.backupInterval", "Backup check interval (seconds)")}>
                <InputGroup value={String(backupInterval)} onChange={(e) => setBackupInterval(Number(e.target.value) || 0)} />
              </FormGroup>
            </div>
          </section>
          <section className="grid gap-2 border-t border-gray-200 pt-4 dark:border-gray-700">
            <h3 className="bp6-heading m-0">{t("rules.failover.quotaHeading", "Monthly usage and budget")}</h3>
            <FormGroup label={t("rules.failover.monthlyBudget", "Optional monthly query budget")}>
              <InputGroup value={monthlyBudget} onChange={(e) => setMonthlyBudget(e.target.value)} />
            </FormGroup>
            <Switch
              checked={autoQuotaFailover}
              label={t("rules.failover.autoQuota", "Fail over when the configured budget is reached")}
              onChange={(e) => setAutoQuotaFailover(e.currentTarget.checked)}
            />
            <FormGroup label={t("rules.failover.designatedBackup", "Verified backup for budget failover")}>
              <HTMLSelect
                value={designatedBackup}
                onChange={(e) => setDesignatedBackup(e.target.value)}
                options={[{ label: t("rules.failover.none", "None"), value: "" }, ...endpoints.map((row) => ({ label: row.name, value: row.id }))]}
              />
            </FormGroup>
          </section>
          <section className="grid gap-2 border-t border-gray-200 pt-4 dark:border-gray-700">
            <h3 className="bp6-heading m-0">{t("rules.failover.telegramHeading", "Telegram notifications")}</h3>
            <p className="bp6-text-muted m-0">{t("rules.failover.telegramScope", "One destination for all NextDNS sources in this DNS Worker profile. Save changes before sending a test.")}</p>
            <Switch
              checked={telegramEnabled}
              label={t("rules.failover.telegramEnable", "Send Telegram alerts")}
              onChange={(e) => setTelegramEnabled(e.currentTarget.checked)}
            />
            <FormGroup label={t("rules.failover.chatId", "Telegram Chat ID")}>
              <InputGroup value={chatId} onChange={(e) => setChatId(e.target.value)} />
            </FormGroup>
            <FormGroup
              label={t("rules.failover.botToken", "Telegram Bot Token")}
              helperText={config?.telegram.token_configured
                ? t("rules.failover.tokenConfigured", "A token is stored on the server. Leave blank to keep it.")
                : t("rules.failover.tokenHelp", "Stored on the server and never shown again.")}
            >
              <InputGroup type="password" value={botToken} onChange={(e) => setBotToken(e.target.value)} />
            </FormGroup>
            <div>
              <Button
                onClick={() => void sendTelegramTest()}
                loading={telegramTestStatus === "sending"}
                disabled={saving || telegramDraftChanged || !config?.telegram.token_configured || !config.telegram.chat_id}
                text={t("rules.failover.telegramTest", "Send Telegram test")}
              />
            </div>
            {telegramTestStatus === "sent" && <Callout intent={Intent.SUCCESS}>{t("rules.failover.telegramSent", "Test message sent.")}</Callout>}
            {telegramTestStatus === "failed" && <Callout intent={Intent.DANGER}>{t("rules.failover.telegramFailed", "Test failed. Check the saved Bot Token and Chat ID.")}</Callout>}
          </section>
          {config?.status && (
            <Callout>
              {t("rules.failover.activeSource", "Active source")}: {config.status.active_endpoint_name || t("rules.failover.none", "None")}
              {config.status.health.map((row) => {
                const name = endpoints.find((item) => item.id === row.endpoint_id)?.name || row.endpoint_id;
                return (
                  <div key={row.endpoint_id}>
                    {name}: {row.status}
                    {row.last_success_at ? ` · ${new Date(row.last_success_at * 1000).toLocaleString()}` : ""}
                  </div>
                );
              })}
            </Callout>
          )}
          {config?.usage?.map((group) => (
            <div key={group.account_group} className="text-sm">
              {group.account_group}: {group.used}
              {group.observing
                ? ` · ${t("rules.failover.observing", "Observing")}`
                : ` · ${t("rules.failover.predicted", "Predicted month-end")} ${group.predicted_month_end ?? "-"}`}
            </div>
          ))}
          {error && <Callout intent={Intent.DANGER}>{error}</Callout>}
          <div className="flex flex-wrap gap-2">
            <Button intent={Intent.PRIMARY} loading={saving} onClick={() => void save()} text={t("rules.failover.save", "Save settings")} />
            <Button
              onClick={() => void checkNextDnsFailover(profileId).then(load).catch((e: unknown) => setError(e instanceof Error ? e.message : "check failed"))}
              text={t("rules.failover.checkNow", "Check now")}
            />
            {endpoints[0] && (
              <Button
                onClick={() => void clearNextDnsLearned(profileId, endpoints[0].id).then(load)}
                text={t("rules.failover.clearLearned", "Clear learned results for first source")}
              />
            )}
          </div>
        </div>
      )}
    </Card>
  );
};
