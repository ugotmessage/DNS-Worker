import React from "react";
import { Button, Callout, FormGroup, HTMLSelect, Intent, Switch, Tag } from "@blueprintjs/core";
import { useTranslation } from "react-i18next";
import type { ProfileSettings } from "../types";
import type { DnsRegistryEntryView, DnsRegistryView } from "../../../services/dnsRegistry";
import { allRegistryEntries, refsOf, selectableAllowResolvers, selectableTeachers } from "../../DnsManagementView/utils/dnsRegistryUi";
import { connectivityLabel, filteringLabel } from "../../DnsManagementView";

interface PanelProps {
  settings: ProfileSettings;
  setSettings: (settings: ProfileSettings) => void;
  registry: DnsRegistryView | null;
  /** Opens DNS Management in a modal over the flow (no navigation away). */
  onOpenDnsManagement: () => void;
}

/** DNS filtering stage: filtering-service references in failover order + decision policy. */
export const TeacherRefsPanel: React.FC<PanelProps> = ({ settings, setSettings, registry, onOpenDnsManagement }) => {
  const { t } = useTranslation();
  const refs = refsOf(settings);
  const decisions = settings.domain_decisions || {};
  const teacherOptions = selectableTeachers(registry, refs);
  const teacherEntries = refs.teacher_ids
    .map((id) => allRegistryEntries(registry).find((e) => e.id === id))
    .filter(Boolean) as DnsRegistryEntryView[];
  // The system picks one shared test question from the account's
  // learned verdicts, so automatic failover needs no manual setup.
  // Only warn while the account has no learned verdicts at all yet.
  const autoFailoverReady = teacherEntries.some(
    (e) => e.filter_check_block_domain || e.health_block_domain
  );
  const teacherEnabled = decisions.enabled ?? refs.teacher_ids.length > 0;
  const learningEnabled = decisions.learning_enabled ?? (teacherEnabled && refs.teacher_ids.length > 0);

  const updateRefs = (patch: Partial<typeof refs>) => {
    setSettings({ ...settings, dns_refs: { ...refs, ...patch } });
  };
  const updateDecisions = (patch: Record<string, unknown>) => {
    setSettings({
      ...settings,
      domain_decisions: { ...decisions, ...patch } as ProfileSettings["domain_decisions"]
    });
  };
  const move = (index: number, delta: number) => {
    const ids = [...refs.teacher_ids];
    const target = index + delta;
    if (target < 0 || target >= ids.length) return;
    [ids[index], ids[target]] = [ids[target], ids[index]];
    updateRefs({ teacher_ids: ids });
  };

  return (
    <div className="grid gap-4">
      <p className="bp6-text-muted m-0 text-sm">
        {t(
          "dnsManagement.teacherHelp",
          "Unknown domains are sent to these DNS filtering services in order. Currently supported filtering provider: NextDNS; other DNS filtering providers can be added later. Cache, local rules, external lists, and learned verdicts are handled locally first; blocks are answered locally."
        )}{" "}
        <Button minimal small intent={Intent.PRIMARY} className="!px-1" onClick={onOpenDnsManagement} text={t("dnsManagement.title", "DNS 管理")} />
      </p>
      {!registry && (
        <Callout intent={Intent.WARNING}>
          {t("dnsManagement.registryUnavailable", "DNS registry could not be loaded; reference names may be incomplete.")}
        </Callout>
      )}
      {refs.teacher_ids.length > 1 && registry && !autoFailoverReady && (
        <Callout intent={Intent.WARNING}>
          {t(
            "dnsManagement.autoFailoverPending",
            "Automatic failover is not judging yet: this account has no learned verdicts to pick a test domain from. Once verdicts accumulate it activates on its own — nothing to set up."
          )}
        </Callout>
      )}
      {refs.teacher_ids.length === 0 && (
        <Callout>
          {t("dnsManagement.noTeachers", "No DNS filtering referenced. Unknown domains follow the default policy.")}
        </Callout>
      )}
      <div className="text-sm font-medium">{t("dnsManagement.teacherOrder", "DNS filtering order")}</div>
      <div className="grid gap-2">
        {refs.teacher_ids.map((id, index) => {
          const entry = allRegistryEntries(registry).find((e) => e.id === id);
          const disabled = (refs.disabled_teacher_ids || []).includes(id) || entry?.enabled === false;
          const connectivity = entry ? connectivityLabel(entry, t) : null;
          const filtering = entry ? filteringLabel(entry, t) : null;
          return (
            <div
              key={id}
              className="flex flex-wrap items-center gap-2 rounded border border-gray-200 p-2 dark:border-gray-700"
            >
              <Tag minimal round>{index + 1}</Tag>
              <strong className="min-w-0 flex-1 break-words">{entry?.name || id}</strong>
              {connectivity && <Tag minimal round intent={connectivity.intent}>{connectivity.text}</Tag>}
              {filtering && <Tag minimal round intent={filtering.intent}>{filtering.text}</Tag>}
              <Switch
                checked={!disabled}
                label={t("dnsManagement.enabled", "Enabled")}
                onChange={(e) => {
                  const set = new Set(refs.disabled_teacher_ids || []);
                  if (e.currentTarget.checked) set.delete(id); else set.add(id);
                  updateRefs({ disabled_teacher_ids: [...set] });
                }}
              />
              <Button small minimal icon="arrow-up" aria-label="Move up" disabled={index === 0} onClick={() => move(index, -1)} />
              <Button small minimal icon="arrow-down" aria-label="Move down" disabled={index === refs.teacher_ids.length - 1} onClick={() => move(index, 1)} />
              <Button
                small
                minimal
                intent={Intent.DANGER}
                icon="trash"
                aria-label="Remove"
                onClick={() => updateRefs({
                  teacher_ids: refs.teacher_ids.filter((x) => x !== id),
                  disabled_teacher_ids: (refs.disabled_teacher_ids || []).filter((x) => x !== id)
                })}
              />
            </div>
          );
        })}
      </div>
      <FormGroup label={t("dnsManagement.addTeacher", "Add DNS filtering")}>
        <HTMLSelect
          value=""
          options={[
            { label: teacherOptions.length
              ? t("dnsManagement.selectTeacher", "Select a DNS filtering entry…")
              : t("dnsManagement.noMoreTeachers", "No more DNS filtering entries — add one in DNS Management"),
              value: "" },
            ...teacherOptions.map((e) => ({ label: `${e.name} (${e.masked_url})`, value: e.id }))
          ]}
          onChange={(e) => {
            if (e.target.value) updateRefs({ teacher_ids: [...refs.teacher_ids, e.target.value] });
          }}
        />
      </FormGroup>
      <div className="grid gap-2">
        <Switch
          checked={teacherEnabled}
          label={t("dnsManagement.teacherEnabled", "Ask DNS filtering for unknown domains")}
          onChange={(e) => updateDecisions({ enabled: e.currentTarget.checked })}
        />
        <Switch
          checked={learningEnabled}
          label={t("dnsManagement.learning", "Learn DNS filtering verdicts locally")}
          onChange={(e) => updateDecisions({ learning_enabled: e.currentTarget.checked })}
        />
      </div>
    </div>
  );
};

/** Allow stage: primary/backup resolvers plus the general upstream. */
export const AllowRefsPanel: React.FC<PanelProps> = ({ settings, setSettings, registry, onOpenDnsManagement }) => {
  const { t } = useTranslation();
  const refs = refsOf(settings);
  const resolverOptions = selectableAllowResolvers(registry);
  const upstreamOptions = allRegistryEntries(registry);

  const updateRefs = (patch: Partial<typeof refs>) => {
    setSettings({ ...settings, dns_refs: { ...refs, ...patch } });
  };
  const setResolver = (slot: number, id: string) => {
    const ids = [...refs.allow_resolver_ids];
    if (id) ids[slot] = id; else ids.splice(slot, 1);
    updateRefs({ allow_resolver_ids: [...new Set(ids.filter(Boolean))] });
  };

  return (
    <div className="grid gap-4">
      <p className="bp6-text-muted m-0 text-sm">
        {t(
          "dnsManagement.allowHelp",
          "After DNS filtering allows a domain, the primary resolver fetches the real answer; the backup is used only on timeout, connection failure, or SERVFAIL. Filtering entries cannot be chosen here, so filtering queries are not double-counted."
        )}{" "}
        <Button minimal small intent={Intent.PRIMARY} className="!px-1" onClick={onOpenDnsManagement} text={t("dnsManagement.title", "DNS 管理")} />
      </p>
      {!registry && (
        <Callout intent={Intent.WARNING}>
          {t("dnsManagement.registryUnavailable", "DNS registry could not be loaded; reference names may be incomplete.")}
        </Callout>
      )}
      <div className="grid gap-3 md:grid-cols-2">
        <FormGroup label={t("dnsManagement.primaryResolver", "Primary resolver")}>
          <HTMLSelect
            value={refs.allow_resolver_ids[0] || ""}
            options={resolverOptions.map((e) => ({ label: e.name, value: e.id }))}
            onChange={(e) => setResolver(0, e.target.value)}
          />
        </FormGroup>
        <FormGroup label={t("dnsManagement.backupResolver", "Backup resolver")}>
          <HTMLSelect
            value={refs.allow_resolver_ids[1] || ""}
            options={[
              { label: t("dnsManagement.none", "None"), value: "" },
              ...resolverOptions
                .filter((e) => e.id !== refs.allow_resolver_ids[0])
                .map((e) => ({ label: e.name, value: e.id }))
            ]}
            onChange={(e) => setResolver(1, e.target.value)}
          />
        </FormGroup>
      </div>
      <FormGroup
        label={t("dnsManagement.generalUpstream", "General upstream")}
        helperText={t(
          "dnsManagement.generalUpstreamHelp",
          "Used for local whitelist passes, paused filtering, and when DNS filtering is off."
        )}
      >
        <HTMLSelect
          value={refs.upstream_id || ""}
          options={[
            { label: t("dnsManagement.defaultUpstream", "Default (Cloudflare)"), value: "" },
            ...upstreamOptions.map((e) => ({ label: e.name, value: e.id }))
          ]}
          onChange={(e) => updateRefs({ upstream_id: e.target.value || undefined })}
        />
      </FormGroup>
    </div>
  );
};
