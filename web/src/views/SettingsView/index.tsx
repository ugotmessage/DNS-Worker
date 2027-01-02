import React, { useState, useEffect, useRef, useCallback } from "react";
import { Button, Card, Dialog, DialogBody, Spinner, Intent, FormGroup, InputGroup } from "@blueprintjs/core";
import { useTranslation } from "react-i18next";

import type {  Profile, ProfileSettings, SettingsViewProps, TestResponse  } from "./types";
import { SettingsHeader } from "./components/SettingsHeader";
import { QueryFlow, type FlowNode, type FlowNodeId } from "./components/QueryFlow";
import { AllowRefsPanel, TeacherRefsPanel } from "./components/DnsRefsPanel";
import { entryName } from "../DnsManagementView/utils/dnsRegistryUi";
import { connectivityLabel, filteringLabel, DnsManagementSection } from "../DnsManagementView";
import { DefaultPolicyCard } from "./components/DefaultPolicyCard";
import { LogRetentionCard } from "./components/LogRetentionCard";
import { LocalRetentionCard } from "./components/LocalRetentionCard";
import { AdvancedEcsCard } from "./components/AdvancedEcsCard";
import { BestEffortEchCard } from "./components/BestEffortEchCard";
import { TtlOverrideCard } from "./components/TtlOverrideCard";
import { PauseFilteringCard } from "./components/PauseFilteringCard";
import { CustomRulesSection } from "../RulesView/components/CustomRulesSection";
import { DomainDecisionCard } from "../RulesView/components/DomainDecisionCard";
import { ExternalListsSection } from "../FilteringView/components/ExternalListsSection";
import { DnsTestCard } from "./components/DnsTestCard";
import { ProfileDangerZone } from "./components/ProfileDangerZone";
import { blockModeLabel, unknownPolicyLabel } from "./components/flowLabels";
import { useLogRetentionOptions } from "./hooks";
import { PAGE_CONTAINER_STANDARD } from "../../constants/layout";
import {
  getProfileDetails,
  renameProfile,
  updateProfileSettings,
  testResolution,
  getProfileRules,
  getProfileLists,
  getDomainDecisions,
  getDnsRegistry,
  type DnsRegistryView
} from "../../services";
import { executeWithTimeout } from "../../utils/async";
import { subscribeWebMcpDataChanged } from "../../webmcp";

export const SettingsView: React.FC<SettingsViewProps> = ({ profileId, toasterRef, currentUser, onSavingChange }) => {
  const [profile, setProfile] = useState<Profile | null>(null);
  const [settings, setSettings] = useState<ProfileSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [registry, setRegistry] = useState<DnsRegistryView | null>(null);
  // Counts for the local-rules flow node; null = not loaded / failed,
  // shown as an em dash rather than a fabricated zero.
  const [localCounts, setLocalCounts] = useState<{ profileId: string; rules: number | null; lists: number | null; learned: number | null }>({
    profileId: "",
    rules: null,
    lists: null,
    learned: null
  });
  const [selectedNode, setSelectedNode] = useState<FlowNodeId>("teacher");
  // Local-source management opens in a modal over the flow instead of
  // navigating away (Park 2027-01-02: no way back from the linked pages).
  const [openSourceModal, setOpenSourceModal] = useState<"rules" | "lists" | "decision" | null>(null);
  // DNS Management likewise opens in a modal from the filtering and
  // allow-resolution panels instead of navigating to /dns.
  const [openDnsModal, setOpenDnsModal] = useState(false);
  const { t } = useTranslation();
  const logRetentionOptions = useLogRetentionOptions(
    currentUser?.role === "admin",
    currentUser?.max_log_retention_days ?? (currentUser?.role === "admin" ? 30 : 7)
  );

  useEffect(() => {
    onSavingChange?.(saving);
    return () => {
      onSavingChange?.(false);
    };
  }, [saving, onSavingChange]);

  const isInitialLoad = useRef(true);
  const debounceTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastConfirmedSettingsRef = useRef<ProfileSettings | null>(null);
  const saveSeqRef = useRef(0);

  const cloneSettings = (s: ProfileSettings): ProfileSettings => {
    return typeof structuredClone === "function" ? structuredClone(s) : JSON.parse(JSON.stringify(s));
  };

  const [isEditingName, setIsEditingName] = useState(false);
  const [editName, setEditName] = useState("");

  // DNS 测试相关状态
  const [testInput, setTestInput] = useState({
    domain: "o-o.myaddr.l.google.com",
    type: "TXT",
  });
  const [testResult, setTestResult] = useState<TestResponse | null>(null);
  const [testing, setTesting] = useState(false);

  const fetchProfile = useCallback(async () => {
    setLoading(true);
    try {
      const data = (await getProfileDetails(profileId)) as Profile;
      setProfile(data);
      setEditName(data.name);
      const parsed = JSON.parse(data.settings) as ProfileSettings;
      lastConfirmedSettingsRef.current = cloneSettings(parsed);
      setSettings(parsed);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  }, [profileId]);

  const refreshRegistry = useCallback(() => {
    getDnsRegistry().then(setRegistry).catch(() => {});
  }, []);

  useEffect(() => {
    let cancelled = false;
    getDnsRegistry().then((view) => { if (!cancelled) setRegistry(view); }).catch(() => { if (!cancelled) setRegistry(null); });
    return () => { cancelled = true; };
  }, [profileId]);

  const closeDnsModal = useCallback(() => {
    setOpenDnsModal(false);
    // Entries added/edited/deleted inside the modal must show up in the
    // filtering order and resolver options without a manual reload.
    refreshRegistry();
  }, [refreshRegistry]);

  const handleRegistryChange = useCallback((view: DnsRegistryView) => setRegistry(view), []);

  const patchLocalCounts = useCallback((fields: Partial<{ rules: number; lists: number; learned: number }>) => {
    setLocalCounts((prev) => prev.profileId === profileId
      ? { ...prev, ...fields }
      : { profileId, rules: null, lists: null, learned: null, ...fields });
  }, [profileId]);

  const refreshLocalCounts = useCallback(() => {
    getProfileRules(profileId).then((rules) => patchLocalCounts({ rules: rules.length })).catch(() => {});
    getProfileLists(profileId)
      .then((lists) => patchLocalCounts({ lists: lists.filter((list) => Boolean(list.enabled)).length }))
      .catch(() => {});
    getDomainDecisions(profileId).then((config) => patchLocalCounts({ learned: config.learned_total })).catch(() => {});
  }, [profileId, patchLocalCounts]);

  useEffect(() => {
    refreshLocalCounts();
  }, [refreshLocalCounts]);

  const closeSourceModal = useCallback(() => {
    setOpenSourceModal(null);
    // Whatever changed inside the modal, the node summary and panel
    // counts must reflect it without a page reload.
    refreshLocalCounts();
  }, [refreshLocalCounts]);

  const handleRulesCountChange = useCallback((count: number) => patchLocalCounts({ rules: count }), [patchLocalCounts]);
  const handleListsCountChange = useCallback((count: number) => patchLocalCounts({ lists: count }), [patchLocalCounts]);
  const handleLearnedTotalChange = useCallback((total: number) => patchLocalCounts({ learned: total }), [patchLocalCounts]);

  useEffect(() => {
    isInitialLoad.current = true;
    if (debounceTimer.current) {
      clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
    void fetchProfile();
  }, [fetchProfile]);

  // Auto-refresh Profile details and settings when a WebMCP agent modifies policy or pause state
  useEffect(() => {
    return subscribeWebMcpDataChanged((detail) => {
      if (
        (detail.scope === "profile_settings" || detail.scope === "all") &&
        (!detail.profileId || detail.profileId === profileId)
      ) {
        isInitialLoad.current = true;
        void fetchProfile();
      }
    });
  }, [fetchProfile, profileId]);

  useEffect(() => {
    if (!loading && settings && isInitialLoad.current) {
      const timer = setTimeout(() => {
        isInitialLoad.current = false;
        if (settings) {
          lastConfirmedSettingsRef.current = cloneSettings(settings);
        }
      }, 500);
      return () => clearTimeout(timer);
    }
  }, [loading, settings]);

  useEffect(() => {
    return () => {
      if (debounceTimer.current) clearTimeout(debounceTimer.current);
    };
  }, []);

  const updateProfileName = async () => {
    const trimmedName = editName.trim();
    if (!trimmedName || trimmedName === profile?.name) {
      setIsEditingName(false);
      return;
    }
    const previousName = profile?.name || "";
    setSaving(true);
    try {
      await executeWithTimeout(renameProfile(profileId, trimmedName), 10000);
      setProfile((prev) => (prev ? { ...prev, name: trimmedName } : null));
      setEditName(trimmedName);
      setIsEditingName(false);
      toasterRef?.current?.show({
        message: t("common.saveSuccess", "保存成功"),
        intent: Intent.SUCCESS,
        icon: "tick",
      });
    } catch (e: any) {
      console.error(e);
      // Revert to original profile name
      setEditName(previousName);
      setIsEditingName(false);
      const rawErr = e.message;
      let errMsg = rawErr;
      if (rawErr === "The profile name already exists") {
        errMsg = t("common.profileNameExists", "The profile name already exists");
      } else if (rawErr === "Invalid Profile Name format") {
        errMsg = t("common.profileNameFormatError", "Invalid Profile Name format");
      }
      toasterRef?.current?.show({
        message: errMsg || t("common.saveFailed", "保存失败"),
        intent: Intent.DANGER,
        icon: "error",
      });
    } finally {
      setSaving(false);
    }
  };

  const saveSettings = useCallback(async (settingsToSave: ProfileSettings) => {
    if (!settingsToSave) return;
    const currentSeq = ++saveSeqRef.current;
    setSaving(true);
    try {
      const payload = cloneSettings(settingsToSave);
      const teacherCount = payload.dns_refs?.teacher_ids.length ?? payload.domain_decisions?.endpoints?.length ?? (payload.domain_decisions?.classifier_url ? 1 : 0);
      if (payload.domain_decisions && teacherCount === 0 && payload.domain_decisions.learning_enabled) {
        payload.domain_decisions.learning_enabled = false;
      }
      await executeWithTimeout(updateProfileSettings(profileId, payload as any), 10000);
      if (currentSeq === saveSeqRef.current) {
        lastConfirmedSettingsRef.current = cloneSettings(settingsToSave);
        toasterRef?.current?.show({
          message: t("common.saveSuccess", "保存成功"),
          intent: Intent.SUCCESS,
          icon: "tick",
        });
      }
    } catch (e) {
      console.error(e);
      if (currentSeq === saveSeqRef.current) {
        // 1. 取消正在等待的防抖定时器，防止覆盖回滚
        if (debounceTimer.current) {
          clearTimeout(debounceTimer.current);
          debounceTimer.current = null;
        }
        // 2. 将视图显示的值恢复为上一次保存成功的原值
        if (lastConfirmedSettingsRef.current) {
          setSettings(cloneSettings(lastConfirmedSettingsRef.current));
        }
        // 3. Toast 提示保存失败
        toasterRef?.current?.show({
          message: t("common.saveFailed", "保存失败"),
          intent: Intent.DANGER,
          icon: "error",
        });
      }
    } finally {
      if (currentSeq === saveSeqRef.current) {
        setSaving(false);
      }
    }
  }, [profileId, toasterRef, t]);

  const debouncedSave = useCallback(
    (newSettings: ProfileSettings) => {
      if (debounceTimer.current) clearTimeout(debounceTimer.current);
      debounceTimer.current = setTimeout(() => {
        saveSettings(newSettings);
      }, 600);
    },
    [saveSettings],
  );

  const handleSettingsChange = useCallback(
    (newSettings: ProfileSettings) => {
      setSettings(newSettings);
      if (!isInitialLoad.current) {
        debouncedSave(newSettings);
      }
    },
    [debouncedSave],
  );

  const handleDnsTest = async () => {
    if (!testInput.domain) return;
    setTesting(true);
    setTestResult(null);
    try {
      const data = await testResolution(profileId, testInput);
      setTestResult(data);
    } catch (e) {
      console.error(e);
    } finally {
      setTesting(false);
    }
  };

  const exportProfile = async () => {
    if (!profile || !settings) return;
    try {
      const [rawRules, rawLists] = await Promise.all([
        getProfileRules(profileId).catch(() => []),
        getProfileLists(profileId).catch(() => [])
      ]);

      const seenPatterns = new Set<string>();
      const rules = (rawRules || []).filter((r) => {
        const norm = (r.pattern || "").trim().toLowerCase();
        if (!norm || seenPatterns.has(norm)) return false;
        seenPatterns.add(norm);
        return true;
      });

      const seenUrls = new Set<string>();
      const filters = (rawLists || [])
        .filter((l) => {
          const norm = (l.url || "").trim().toLowerCase();
          if (!norm || seenUrls.has(norm)) return false;
          seenUrls.add(norm);
          return true;
        })
        .map((l) => ({
          url: l.url,
          enabled: Boolean(l.enabled)
        }));

      // Profile export schema version: v1 = legacy (rules only), v2 = added external filter lists (filters)
      const exportData = {
        version: 2,
        name: profile.name,
        settings: settings,
        rules: rules,
        filters: filters,
        exported_at: Math.floor(Date.now() / 1000),
      };

      const blob = new Blob([JSON.stringify(exportData, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `dns-worker-${profile.name || profileId}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      toasterRef?.current?.show({
        message: t("settings.exportSuccess", "配置成功导出"),
        intent: Intent.SUCCESS,
        icon: "download",
      });
    } catch (e) {
      console.error(e);
      toasterRef?.current?.show({
        message: t("settings.exportError", "导出失败"),
        intent: Intent.DANGER,
        icon: "error",
      });
    }
  };

  if (loading || !settings)
    return (
      <div className="p-20 flex justify-center">
        <Spinner />
      </div>
    );

  const refs = settings.dns_refs || {
    teacher_ids: [],
    disabled_teacher_ids: [],
    allow_resolver_ids: ["builtin:google-doh", "builtin:cloudflare-doh"]
  };
  const decisions = settings.domain_decisions || {};
  const builtinNames: Record<string, string> = {
    "builtin:google-doh": "Google",
    "builtin:cloudflare-doh": "Cloudflare"
  };
  const displayName = (id: string) => {
    const name = entryName(registry, id);
    return name === id ? (builtinNames[id] || id) : name;
  };
  const legacyTeacherNames = [...(decisions.endpoints || [])]
    .sort((a, b) => a.order - b.order)
    .map((endpoint) => endpoint.name)
    .filter(Boolean);
  const teacherNames = refs.teacher_ids.length
    ? refs.teacher_ids.map((id) => {
        const disabled = (refs.disabled_teacher_ids || []).includes(id);
        return `${displayName(id)}${disabled ? ` (${t("dnsManagement.disabled", "Disabled")})` : ""}`;
      })
    : legacyTeacherNames;
  const teacherEntries = refs.teacher_ids
    .map((id) => [...(registry?.entries || []), ...(registry?.builtins || [])].find((entry) => entry.id === id))
    .filter(Boolean);
  // Worst filtering/connectivity fact across referenced entries, using the
  // same split labels as DNS Management (never one merged health word).
  const worstTeacherEntry =
    teacherEntries.find((entry) => entry!.health_status === "unavailable") ||
    teacherEntries.find((entry) => entry!.health_status === "filter_failed") ||
    teacherEntries.find((entry) => entry!.health_status === "reachable") ||
    teacherEntries[0];
  const teacherHealth = worstTeacherEntry
    ? (worstTeacherEntry.health_status === "unavailable"
        ? connectivityLabel(worstTeacherEntry, t)
        : filteringLabel(worstTeacherEntry, t))
    : undefined;
  const teacherEnabled = decisions.enabled ?? teacherNames.length > 0;
  const learningEnabled = decisions.learning_enabled ?? (teacherEnabled && teacherNames.length > 0);
  const unknownPolicy = decisions.unknown_policy || "BLOCK";
  const pauseActive = Boolean(settings.pause_filtering?.enabled && (!settings.pause_filtering.expires_at || settings.pause_filtering.expires_at > Math.floor(Date.now() / 1000)));
  const echEnabled = typeof settings.best_effort_ech === "boolean"
    ? settings.best_effort_ech
    : Boolean(settings.best_effort_ech?.enabled);
  const ttlEnabled = Object.values(settings.ttl_override || {}).filter((rule) => rule?.enabled).length;
  const onOff = (enabled: boolean) => enabled
    ? t("dnsManagement.enabled", "Enabled")
    : t("dnsManagement.disabled", "Disabled");
  const defaultPolicyLabel = settings.default_policy === "BLOCK"
    ? t("settings.blockAll", "Block all queries")
    : t("settings.allowAll", "Allow all queries");
  const unknownLabel = unknownPolicyLabel(t, unknownPolicy);

  // Naming rule for the whole flow: node title == panel heading, summary
  // field name == control label inside the panel, summary value == the
  // exact option text. No raw enum values in summaries.
  const logRetentionLabel =
    logRetentionOptions.find((option) => option.value === settings.log_retention_days)?.label ||
    `${settings.log_retention_days} ${t("settings.daysUnit", "Days")}`;
  const countOrDash = (count: number | null, key: string, fallback: string) =>
    count === null ? "\u2014" : t(key, fallback, { count });
  const counts = localCounts.profileId === profileId ? localCounts : { rules: null, lists: null, learned: null };
  const customRulesCount = countOrDash(counts.rules, "dnsManagement.flowCustomRulesCount", "{{count}} rules");
  const externalListsCount = countOrDash(counts.lists, "dnsManagement.flowExternalListsCount", "{{count}} enabled");
  const learnedCount = countOrDash(counts.learned, "dnsManagement.flowLearnedCount", "{{count}} in total");
  const flowNodes: FlowNode[] = [
    {
      id: "query",
      title: t("dnsManagement.flowQuery", "Query arrives"),
      summary: `${t("dnsManagement.profileName", "Profile name")}: ${profile?.name || profileId}`
    },
    {
      id: "cache",
      title: t("dnsManagement.flowCache", "Cache"),
      summary: t("dnsManagement.flowCacheSummary", "Answered locally when a valid cached verdict exists")
    },
    {
      id: "rules",
      title: t("dnsManagement.flowRules", "Local rules & lists"),
      summary: `${t("rules.title", "Custom Rules")}: ${customRulesCount} · ${t("filtering.title", "External Lists")}: ${externalListsCount} · ${t("dnsManagement.flowLearnedVerdicts", "Learned verdicts")}: ${learnedCount} · ${t("settings.pauseFilteringTitle", "Pause Filtering")}: ${onOff(pauseActive)}`,
      status: pauseActive ? { text: t("settings.pauseFilteringTitle", "Pause Filtering"), intent: Intent.WARNING } : undefined
    },
    {
      id: "teacher",
      title: t("dnsManagement.flowTeacher", "DNS filtering"),
      summary: `${t("dnsManagement.teacherOrder", "DNS filtering order")}: ${teacherNames.length ? teacherNames.join(" \u2192 ") : t("dnsManagement.none", "None")} · ${t("dnsManagement.teacherEnabled", "Ask DNS filtering for unknown domains")}: ${onOff(teacherEnabled)} · ${t("dnsManagement.learning", "Learn DNS filtering verdicts locally")}: ${onOff(learningEnabled)}`,
      status: !teacherEnabled
        ? { text: t("dnsManagement.disabled", "Disabled"), intent: Intent.WARNING }
        : teacherHealth
    },
    {
      id: "allow",
      title: t("dnsManagement.flowAllow", "DNS resolution after allow"),
      summary: `${t("dnsManagement.primaryResolver", "Primary resolver")}: ${refs.allow_resolver_ids[0] ? displayName(refs.allow_resolver_ids[0]) : "Google"} · ${t("dnsManagement.backupResolver", "Backup resolver")}: ${refs.allow_resolver_ids[1] ? displayName(refs.allow_resolver_ids[1]) : t("dnsManagement.none", "None")} · ${t("dnsManagement.generalUpstream", "General upstream")}: ${refs.upstream_id ? displayName(refs.upstream_id) : t("dnsManagement.defaultUpstream", "Default (Cloudflare)")}`
    },
    {
      id: "response",
      title: t("dnsManagement.flowResponse", "How the response is adjusted"),
      summary: `${t("settings.sendEcs", "Send ECS")}: ${onOff(Boolean(settings.ecs?.enabled))} · ${t("settings.enableEch", "Enable ECH Rewrite")}: ${onOff(echEnabled)} · ${t("settings.ttlOverrideTitle", "TTL Override")}: ${t("dnsManagement.ttlEnabledCount", "{{count}} enabled", { count: ttlEnabled })}`
    }
  ];
  const branchNodes: FlowNode[] = [
    {
      id: "block",
      title: t("dnsManagement.flowBlock", "When there's no answer or it's blocked"),
      summary: `${t("settings.onNoMatch", "On No Match")}: ${defaultPolicyLabel} · ${t("settings.blockModeTitle", "Block Response Mode")}: ${blockModeLabel(t, settings.block_mode)} · ${t("dnsManagement.unknownPolicy", "When DNS filtering has no answer")}: ${unknownLabel}`
    },
    {
      id: "other",
      title: t("dnsManagement.flowOther", "Other settings"),
      summary: `${t("settings.retentionDuration", "Duration")}: ${logRetentionLabel} · ${t("settings.localRetentionTitle", "Local Storage & Retention")} · ${t("settings.testToolTitle", "Resolution Test Tool")} · ${t("settings.dangerZone", "Danger Zone")}`
    }
  ];

  const selectedPanel = () => {
    switch (selectedNode) {
      case "query":
        return (
          <div className="grid gap-4">
            <FormGroup label={t("dnsManagement.profileName", "Profile name")}>
              <InputGroup readOnly value={profile?.name || profileId} />
            </FormGroup>
            <p className="bp6-text-muted m-0 text-sm">{t("dnsManagement.flowQueryHelp", "Queries for this profile enter here. Rename or export the profile from the header above.")}</p>
          </div>
        );
      case "cache":
        return (
          <div className="grid gap-2">
            <p className="m-0 text-sm">{t("dnsManagement.flowCacheSummary", "Answered locally when a valid cached verdict exists")}</p>
            <p className="bp6-text-muted m-0 text-sm">{t("dnsManagement.flowCacheHelp", "The DNS cache is automatic. Local log storage retention is under Other settings because it does not change DNS answers.")}</p>
          </div>
        );
      case "rules": {
        const sources = [
          {
            title: t("rules.title", "Custom Rules"),
            count: customRulesCount,
            help: t("dnsManagement.flowCustomRulesHelp", "Block, allow, or redirect rules you wrote yourself. Highest priority; checked first."),
            modal: "rules" as const,
            linkText: t("rules.title", "Custom Rules")
          },
          {
            title: t("filtering.title", "External Lists"),
            count: externalListsCount,
            help: t("dnsManagement.flowExternalListsHelp", "Blocklists maintained by others that you subscribe to, such as ad lists. Domains on a list are blocked locally without asking DNS filtering, saving quota."),
            modal: "lists" as const,
            linkText: t("filtering.title", "External Lists")
          },
          {
            title: t("dnsManagement.flowLearnedVerdicts", "Learned verdicts"),
            count: learnedCount,
            help: t("dnsManagement.flowLearnedHelp", "Domains DNS filtering already judged are remembered locally, so next time the remembered verdict is used without asking again."),
            modal: "decision" as const,
            linkText: t("rules.decision.title", "Domain decision lookup")
          }
        ];
        return (
          <div className="grid gap-4">
            <p className="bp6-text-muted m-0 text-sm">
              {t("dnsManagement.flowLocalSourcesHelp", "Queries are judged locally in this order first; only domains none of these cover go to DNS filtering.")}
            </p>
            <ol className="m-0 grid list-none gap-3 p-0">
              {sources.map((source, index) => (
                <li key={source.title} className="flex gap-3">
                  <span aria-hidden="true" className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-xs font-semibold">
                    {index + 1}
                  </span>
                  <div className="grid gap-1">
                    <div className="flex flex-wrap items-baseline gap-x-2 text-sm">
                      <span className="font-semibold">{source.title}</span>
                      <span className="bp6-text-muted">{source.count}</span>
                      <Button minimal small intent={Intent.PRIMARY} className="!px-1" onClick={() => setOpenSourceModal(source.modal)} text={source.linkText} />
                    </div>
                    <p className="bp6-text-muted m-0 text-sm">{source.help}</p>
                  </div>
                </li>
              ))}
            </ol>
            <PauseFilteringCard settings={settings} setSettings={handleSettingsChange} />
          </div>
        );
      }
      case "teacher":
        return <TeacherRefsPanel settings={settings} setSettings={handleSettingsChange} registry={registry} onOpenDnsManagement={() => setOpenDnsModal(true)} />;
      case "block":
        return <DefaultPolicyCard settings={settings} setSettings={handleSettingsChange} />;
      case "allow":
        return <AllowRefsPanel settings={settings} setSettings={handleSettingsChange} registry={registry} onOpenDnsManagement={() => setOpenDnsModal(true)} />;
      case "response":
        return (
          <div className="grid grid-cols-1 gap-6 xl:grid-cols-3">
            <AdvancedEcsCard settings={settings} setSettings={handleSettingsChange} />
            <BestEffortEchCard settings={settings} setSettings={handleSettingsChange} />
            <TtlOverrideCard settings={settings} setSettings={handleSettingsChange} />
          </div>
        );
      case "other":
        return (
          <div className="grid gap-6">
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <LogRetentionCard settings={settings} setSettings={handleSettingsChange} isAdmin={currentUser?.role === "admin"} maxRetentionDays={currentUser?.max_log_retention_days ?? (currentUser?.role === "admin" ? 30 : 7)} />
              <LocalRetentionCard profileId={profileId} toasterRef={toasterRef} />
            </div>
            <DnsTestCard testInput={testInput} setTestInput={setTestInput} handleDnsTest={handleDnsTest} testing={testing} testResult={testResult} />
            <ProfileDangerZone profileId={profileId} toasterRef={toasterRef} />
          </div>
        );
    }
  };

  return (
    <div className={`p-0 sm:px-4 lg:px-8 ${PAGE_CONTAINER_STANDARD} mx-auto space-y-6 pb-20`}>
      <SettingsHeader
        profile={profile}
        isEditingName={isEditingName}
        setIsEditingName={setIsEditingName}
        editName={editName}
        setEditName={setEditName}
        updateProfileName={updateProfileName}
        exportProfile={exportProfile}
      />
      <section aria-label={t("dnsManagement.flowTitle", "Query flow")}>
        <h2 className="mb-1 text-lg font-semibold">{t("dnsManagement.flowTitle", "Query flow")}</h2>
        <p className="bp6-text-muted mb-3 text-sm">{t("dnsManagement.flowHelp", "Select a stage to edit only that stage. Current values are shown on each node.")}</p>
        <QueryFlow nodes={flowNodes} branches={branchNodes} selected={selectedNode} onSelect={setSelectedNode} />
      </section>
      <Card>
        <h3 data-flow-panel-title className="mb-4 mt-0 text-base font-semibold">
          {[...flowNodes, ...branchNodes].find((node) => node.id === selectedNode)?.title}
        </h3>
        {selectedPanel()}
      </Card>
      <Dialog
        isOpen={openSourceModal !== null}
        onClose={closeSourceModal}
        title={
          openSourceModal === "rules"
            ? t("rules.title", "Custom Rules")
            : openSourceModal === "lists"
              ? t("filtering.title", "External Lists")
              : t("rules.decision.title", "Domain decision lookup")
        }
        className="flow-source-dialog"
        canOutsideClickClose
        canEscapeKeyClose
      >
        <DialogBody className="flow-source-dialog-body">
          {openSourceModal === "rules" && (
            <CustomRulesSection embedded profileId={profileId} toasterRef={toasterRef} onCountChange={handleRulesCountChange} />
          )}
          {openSourceModal === "lists" && (
            <ExternalListsSection embedded profileId={profileId} toasterRef={toasterRef} onEnabledCountChange={handleListsCountChange} />
          )}
          {openSourceModal === "decision" && (
            <DomainDecisionCard embedded profileId={profileId} onLearnedTotalChange={handleLearnedTotalChange} />
          )}
        </DialogBody>
      </Dialog>
      <Dialog
        isOpen={openDnsModal}
        onClose={closeDnsModal}
        title={t("dnsManagement.title", "DNS 管理")}
        className="flow-source-dialog"
        canOutsideClickClose
        canEscapeKeyClose
      >
        <DialogBody className="flow-source-dialog-body">
          {openDnsModal && (
            <DnsManagementSection embedded toasterRef={toasterRef} onSavingChange={onSavingChange} onRegistryChange={handleRegistryChange} />
          )}
        </DialogBody>
      </Dialog>
    </div>
  );
};
