import React, { useState, useEffect, useRef, useCallback } from "react";
import { Card, Spinner, Intent } from "@blueprintjs/core";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";

import type {  Profile, ProfileSettings, SettingsViewProps, TestResponse  } from "./types";
import { SettingsHeader } from "./components/SettingsHeader";
import { QueryFlow, type FlowNode, type FlowNodeId } from "./components/QueryFlow";
import { AllowRefsPanel, TeacherRefsPanel } from "./components/DnsRefsPanel";
import { entryName } from "../DnsManagementView/utils/dnsRegistryUi";
import { healthLabel } from "../DnsManagementView";
import { DefaultPolicyCard } from "./components/DefaultPolicyCard";
import { LogRetentionCard } from "./components/LogRetentionCard";
import { LocalRetentionCard } from "./components/LocalRetentionCard";
import { AdvancedEcsCard } from "./components/AdvancedEcsCard";
import { BestEffortEchCard } from "./components/BestEffortEchCard";
import { TtlOverrideCard } from "./components/TtlOverrideCard";
import { PauseFilteringCard } from "./components/PauseFilteringCard";
import { DnsTestCard } from "./components/DnsTestCard";
import { ProfileDangerZone } from "./components/ProfileDangerZone";
import { PAGE_CONTAINER_STANDARD } from "../../constants/layout";
import {
  getProfileDetails,
  renameProfile,
  updateProfileSettings,
  testResolution,
  getProfileRules,
  getProfileLists,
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
  const [selectedNode, setSelectedNode] = useState<FlowNodeId>("teacher");
  const { t } = useTranslation();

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

  useEffect(() => {
    let cancelled = false;
    getDnsRegistry().then((view) => { if (!cancelled) setRegistry(view); }).catch(() => { if (!cancelled) setRegistry(null); });
    return () => { cancelled = true; };
  }, [profileId]);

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
  const teacherHealth = teacherEntries.length === 1
    ? healthLabel(teacherEntries[0]!.health_status, t)
    : teacherEntries.some((entry) => entry!.health_status === "unavailable")
      ? healthLabel("unavailable", t)
      : teacherEntries.some((entry) => entry!.health_status === "filter_failed")
        ? healthLabel("filter_failed", t)
        : teacherEntries.length && teacherEntries.every((entry) => entry!.health_status === "healthy")
          ? healthLabel("healthy", t)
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
  const unknownLabel = unknownPolicy === "FAIL"
    ? t("dnsManagement.unknownFail", "Fail closed (SERVFAIL)")
    : t("dnsManagement.unknownBlock", "Block locally");

  const flowNodes: FlowNode[] = [
    {
      id: "query",
      title: t("dnsManagement.flowQuery", "Query arrives"),
      summary: profile?.name || profileId
    },
    {
      id: "cache",
      title: t("dnsManagement.flowCache", "Cache"),
      summary: t("dnsManagement.flowCacheSummary", "Answered locally when a valid cached verdict exists")
    },
    {
      id: "rules",
      title: t("dnsManagement.flowRules", "Local rules & lists"),
      summary: pauseActive
        ? t("dnsManagement.flowPauseActive", "Filtering is paused; queries bypass rules")
        : t("dnsManagement.flowRulesSummary", "Whitelist, blacklist, external lists, then learned verdicts"),
      status: pauseActive ? { text: t("settings.pauseFilteringTitle", "Pause Filtering"), intent: Intent.WARNING } : undefined
    },
    {
      id: "teacher",
      title: t("dnsManagement.flowTeacher", "NextDNS teacher"),
      summary: teacherNames.length
        ? `${teacherNames.join(" → ")} · ${t("dnsManagement.learning", "Learn teacher verdicts locally")}: ${onOff(learningEnabled)} · ${unknownLabel}`
        : t("dnsManagement.noTeachers", "No teacher referenced. Unknown domains follow the default policy."),
      status: !teacherEnabled
        ? { text: t("dnsManagement.disabled", "Disabled"), intent: Intent.WARNING }
        : teacherHealth
    },
    {
      id: "allow",
      title: t("dnsManagement.flowAllow", "Allow resolver"),
      summary: `${refs.allow_resolver_ids.map(displayName).join(" → ") || "Google → Cloudflare"} · ${t("dnsManagement.generalUpstream", "General upstream")}: ${refs.upstream_id ? displayName(refs.upstream_id) : t("dnsManagement.defaultUpstream", "Default (Cloudflare)")}`
    },
    {
      id: "response",
      title: t("dnsManagement.flowResponse", "Response"),
      summary: `ECS ${onOff(Boolean(settings.ecs?.enabled))} · ECH ${onOff(echEnabled)} · TTL ${ttlEnabled}`
    }
  ];
  const branchNodes: FlowNode[] = [
    {
      id: "block",
      title: t("dnsManagement.flowBlock", "Block / policy branch"),
      summary: `${t("settings.defaultPolicyTitle", "Default Policy")}: ${defaultPolicyLabel} · ${settings.block_mode || "NULL_IP"} · ${t("dnsManagement.unknownPolicy", "When the teacher has no answer")}: ${unknownLabel}`
    },
    {
      id: "other",
      title: t("dnsManagement.flowOther", "Other settings"),
      summary: `${t("settings.logRetentionTitle", "Log Retention")}: ${settings.log_retention_days} · ${t("settings.testToolTitle", "Resolution Test Tool")} · ${t("settings.dangerZone", "Danger Zone")}`
    }
  ];

  const selectedPanel = () => {
    switch (selectedNode) {
      case "query":
        return <p className="bp6-text-muted m-0 text-sm">{t("dnsManagement.flowQueryHelp", "Queries for this profile enter here. Rename or export the profile from the header above.")}</p>;
      case "cache":
        return <p className="bp6-text-muted m-0 text-sm">{t("dnsManagement.flowCacheHelp", "The DNS cache is automatic. Local log storage retention is under Other settings because it does not change DNS answers.")}</p>;
      case "rules":
        return (
          <div className="grid gap-4">
            <div className="flex flex-wrap gap-3 text-sm">
              <Link to={`/dash/${profileId}/rules`}>{t("dnsManagement.flowRulesLink", "Open rules and learned verdicts")}</Link>
              <Link to={`/dash/${profileId}/filter`}>{t("dnsManagement.flowFilterLink", "Open external filter lists")}</Link>
            </div>
            <PauseFilteringCard settings={settings} setSettings={handleSettingsChange} />
          </div>
        );
      case "teacher":
        return <TeacherRefsPanel settings={settings} setSettings={handleSettingsChange} registry={registry} />;
      case "block":
        return <DefaultPolicyCard settings={settings} setSettings={handleSettingsChange} />;
      case "allow":
        return <AllowRefsPanel settings={settings} setSettings={handleSettingsChange} registry={registry} />;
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
      <Card>{selectedPanel()}</Card>
    </div>
  );
};
