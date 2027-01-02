import React, { useCallback, useEffect, useMemo, useState } from "react";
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
  Tag,
} from "@blueprintjs/core";
import { Search } from "lucide-react";
import { useTranslation } from "react-i18next";
import {
  getDomainDecisions,
  resetDomainDecisionOverride,
  saveDomainDecisionOverride,
  testDomainDecision,
  updateDomainDecisions,
  type DomainDecisionConfig,
  type DomainDecisionPreview,
} from "../../../services";
import { unknownPolicyOptions } from "../../SettingsView/components/flowLabels";
import {
  beginDomainDecisionTest,
  canSaveDomainDecision,
  completeDomainDecisionTest,
  createDomainDecisionUiState,
  decisionActions,
  decisionReasonKey,
  failDomainDecisionTest,
  filterRecentLearned,
  setDomainDecisionInput,
} from "../utils/domainDecisionUi";

export interface DomainDecisionCardProps {
  profileId: string;
  settingsOnly?: boolean;
  /** Inside a modal: hide the card heading (the modal title carries it). */
  embedded?: boolean;
  /** Reports the learned-verdict total so the flow summary stays current. */
  onLearnedTotalChange?: (total: number) => void;
}

function verdictLabel(t: (key: string, fallback: string) => string, value: string | null | undefined): string {
  if (value === "BLOCK") return t("rules.decision.verdictBlock", "Block");
  if (value === "ALLOW") return t("rules.decision.verdictAllow", "Allow");
  if (value === "UNKNOWN") return t("rules.decision.verdictUnknown", "Unknown");
  if (value === "FAIL") return t("rules.decision.verdictFail", "Error (SERVFAIL)");
  if (value === "REDIRECT") return t("rules.decision.verdictRedirect", "Redirect");
  if (value === "UNCHANGED") return t("rules.decision.verdictUnchanged", "Unchanged");
  return t("rules.decision.verdictNone", "None");
}

export const DomainDecisionCard: React.FC<DomainDecisionCardProps> = ({ profileId, settingsOnly = false, embedded = false, onLearnedTotalChange }) => {
  const { t, i18n } = useTranslation();
  const [config, setConfig] = useState<DomainDecisionConfig | null>(null);
  const [configLoading, setConfigLoading] = useState(true);
  const [configError, setConfigError] = useState<string | null>(null);
  const [savingConfig, setSavingConfig] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [learningEnabled, setLearningEnabled] = useState(false);
  const [classifierUrl, setClassifierUrl] = useState("");
  const [unknownPolicy, setUnknownPolicy] = useState<"BLOCK" | "FAIL" | "ALLOW">("BLOCK");
  const [ui, setUi] = useState(createDomainDecisionUiState);
  const [preview, setPreview] = useState<DomainDecisionPreview | null>(null);
  const [savingOverride, setSavingOverride] = useState(false);
  const [removingOverride, setRemovingOverride] = useState<string | null>(null);

  const loadConfig = useCallback(async () => {
    setConfigLoading(true);
    setConfigError(null);
    try {
      const data = await getDomainDecisions(profileId);
      setConfig(data);
      onLearnedTotalChange?.(data.learned_total);
      setEnabled(Boolean(data.enabled));
      setLearningEnabled(Boolean(data.learning_enabled));
      setClassifierUrl(data.classifier_url || "");
      setUnknownPolicy(data.unknown_policy === "FAIL" || data.unknown_policy === "ALLOW" ? data.unknown_policy : "BLOCK");
    } catch (e: unknown) {
      setConfigError(e instanceof Error ? e.message : t("rules.decision.loadFailed", "Failed to load domain decisions"));
    } finally {
      setConfigLoading(false);
    }
  }, [profileId, t, onLearnedTotalChange]);

  useEffect(() => {
    void loadConfig();
  }, [loadConfig]);

  const saveConfig = async () => {
    setSavingConfig(true);
    setConfigError(null);
    try {
      await updateDomainDecisions(profileId, {
        enabled,
        classifier_url: classifierUrl.trim() || undefined,
        learning_enabled: learningEnabled,
        unknown_policy: unknownPolicy,
      });
      await loadConfig();
    } catch (e: unknown) {
      setConfigError(e instanceof Error ? e.message : t("rules.decision.saveConfigFailed", "Failed to save domain decision settings"));
    } finally {
      setSavingConfig(false);
    }
  };

  const runTest = async () => {
    const next = beginDomainDecisionTest(ui);
    setUi(next);
    setPreview(null);
    if (next.phase !== "testing") return;
    try {
      const result = await testDomainDecision(profileId, ui.input);
      setPreview(result);
      setUi(completeDomainDecisionTest(next, ui.input));
    } catch (e: unknown) {
      setUi(failDomainDecisionTest(next, e instanceof Error ? e.message : t("rules.decision.testFailed", "Test failed")));
    }
  };

  const saveOverride = async (verdict: "BLOCK" | "ALLOW") => {
    if (!canSaveDomainDecision(ui) || !preview) return;
    setSavingOverride(true);
    try {
      await saveDomainDecisionOverride(profileId, preview.hostname, verdict);
      const refreshed = await testDomainDecision(profileId, preview.hostname);
      setPreview(refreshed);
      await loadConfig();
    } catch (e: unknown) {
      setUi(failDomainDecisionTest(ui, e instanceof Error ? e.message : t("rules.decision.saveFailed", "Failed to save override")));
    } finally {
      setSavingOverride(false);
    }
  };

  const restoreAutomatic = async () => {
    if (!canSaveDomainDecision(ui) || !preview) return;
    setSavingOverride(true);
    try {
      await resetDomainDecisionOverride(profileId, preview.hostname);
      const refreshed = await testDomainDecision(profileId, preview.hostname);
      setPreview(refreshed);
      await loadConfig();
    } catch (e: unknown) {
      setUi(failDomainDecisionTest(ui, e instanceof Error ? e.message : t("rules.decision.resetFailed", "Failed to restore automatic decision")));
    } finally {
      setSavingOverride(false);
    }
  };

  const removeOverrideRow = async (domain: string) => {
    setRemovingOverride(domain);
    try {
      await resetDomainDecisionOverride(profileId, domain);
      if (preview && preview.hostname === domain) {
        setPreview(await testDomainDecision(profileId, domain));
      }
      await loadConfig();
    } catch (e: unknown) {
      setConfigError(e instanceof Error ? e.message : t("rules.decision.resetFailed", "Failed to restore automatic decision"));
    } finally {
      setRemovingOverride(null);
    }
  };

  const recentLearned = useMemo(
    () => filterRecentLearned(config?.learned ?? [], ui.input),
    [config, ui.input]
  );
  const actions = preview ? decisionActions(preview) : null;
  const unknownPolicyLabel = preview
    ? unknownPolicyOptions(t).find((option) => option.value === preview.unknown_policy)?.label ?? preview.unknown_policy
    : "";

  const pathLabel = useMemo(() => {
    if (!preview) return "";
    return t(`rules.decision.path.${preview.resolution_path}`, preview.resolution_path);
  }, [preview, t]);

  if (settingsOnly) {
    return (
      <Card elevation={Elevation.ONE} className="mb-8 p-6">
        <h2 className="bp6-heading m-0 mb-4">{t("rules.decision.settingsTitle", "Domain decision settings")}</h2>
        {configLoading ? (
          <div className="flex items-center gap-2 mb-4">
            <Spinner size={16} />
            <span>{t("common.loading", "Loading...")}</span>
          </div>
        ) : (
          <div className="grid gap-4 mb-6">
            <Switch
              checked={enabled}
              label={t("rules.decision.enableFeature", "Enable domain decisions for this profile")}
              onChange={(e) => setEnabled(e.currentTarget.checked)}
            />
            <FormGroup
              label={t("rules.decision.classifierUrl", "NextDNS classifier DoH URL")}
              helperText={t(
                "rules.decision.classifierHelp",
                "Used only to classify unknown domains. Allowed names resolve with Google DNS afterwards."
              )}
            >
              <InputGroup
                value={classifierUrl}
                onChange={(e) => setClassifierUrl(e.target.value)}
                placeholder="https://dns.nextdns.io/xxxxxx"
              />
            </FormGroup>
            <Switch
              checked={learningEnabled}
              disabled={!enabled || !classifierUrl.trim()}
              label={t("rules.decision.enableLearning", "Enable classifier learning")}
              onChange={(e) => setLearningEnabled(e.currentTarget.checked)}
            />
            <FormGroup
              label={t("dnsManagement.unknownPolicy", "When DNS filtering has no answer")}
              helperText={t(
                "dnsManagement.unknownPolicyHelp",
                "Block locally answers with a block. Return an error gives no answer and does not allow the query; the device may retry or ask another DNS. Allow resolves normally and does not look at the \u201con no match\u201d setting; an allowed domain is not learned as allowed, so DNS filtering is asked again next time."
              )}
            >
              <HTMLSelect
                value={unknownPolicy}
                onChange={(e) => setUnknownPolicy(e.target.value as "BLOCK" | "FAIL" | "ALLOW")}
                options={unknownPolicyOptions(t)}
              />
            </FormGroup>
            <div>
              <Button
                intent={Intent.PRIMARY}
                loading={savingConfig}
                onClick={() => void saveConfig()}
                text={t("rules.decision.saveConfig", "Save decision settings")}
              />
            </div>
          </div>
        )}

        {configError && (
          <Callout intent={Intent.DANGER} className="mb-4">
            {configError}
          </Callout>
        )}

      </Card>
    );
  }

  return (
    <Card elevation={Elevation.ONE} className="mb-8 p-6">
      {!embedded && <h2 className="bp6-heading m-0 mb-2">{t("rules.decision.title", "Domain decision lookup")}</h2>}
      <p className="bp6-text-muted mt-0 mb-4">
        {t(
          "rules.decision.subtitle",
          "Check whether a domain is currently blocked or allowed, and why. If you disagree, change it right here."
        )}
      </p>

      <form
        className="flex! flex-col! md:flex-row! md:flex-nowrap! gap-3 items-stretch md:items-end"
        onSubmit={(e) => {
          e.preventDefault();
          void runTest();
        }}
      >
        <FormGroup
          className="flex-1 min-w-0 mb-0"
          label={t("rules.decision.inputLabel", "Domain or URL")}
        >
          <InputGroup
            size="large"
            value={ui.input}
            placeholder={t("rules.decision.inputPlaceholder", "example.com or https://example.com/path")}
            onChange={(e) => {
              setPreview(null);
              setUi(setDomainDecisionInput(ui, e.target.value));
            }}
          />
        </FormGroup>
        <Button
          className="shrink-0"
          type="submit"
          size="large"
          intent={Intent.PRIMARY}
          icon={<Search size={16} />}
          loading={ui.phase === "testing"}
          disabled={!ui.input.trim() || ui.phase === "testing"}
          text={t("rules.decision.search", "Look up")}
        />
      </form>
      <p className="bp6-text-muted text-sm mt-2 mb-0">
        {t("rules.decision.hostnameScope", "Only the domain part counts; paths are ignored. Typing also filters the recently learned list below.")}
      </p>

      {configError && (
        <Callout intent={Intent.DANGER} className="mt-4">
          {configError}
        </Callout>
      )}

      {ui.phase === "testing" && (
        <div className="mt-4 flex items-center gap-2">
          <Spinner size={16} />
          <span>{t("rules.decision.testing", "Looking up...")}</span>
        </div>
      )}

      {ui.phase === "error" && (
        <Callout intent={Intent.DANGER} className="mt-4" title={t("rules.decision.errorTitle", "Lookup failed")}>
          {ui.error}
        </Callout>
      )}

      {ui.phase === "result" && preview && actions && (
        <div className="mt-4 grid gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-lg font-medium">{preview.hostname}</span>
            <Tag
              size="large"
              intent={
                preview.effective_action === "BLOCK"
                  ? Intent.DANGER
                  : preview.effective_action === "ALLOW"
                    ? Intent.SUCCESS
                    : Intent.WARNING
              }
            >
              {verdictLabel(t, preview.effective_action)}
            </Tag>
          </div>
          <p className="m-0">
            {t(decisionReasonKey(preview.resolution_path), "")}
            {preview.resolution_path === "unknown_policy" || preview.resolution_path === "unavailable"
              ? ` ${t("rules.decision.reasonNoAnswerPolicy", "Current setting:")} ${unknownPolicyLabel}`
              : ""}
            {preview.discarded_path ? ` ${t("rules.decision.pathDiscarded", "The URL path was ignored.")}` : ""}
          </p>

          {preview.custom_rule && (
            <Callout intent={preview.custom_rule_conflict ? Intent.WARNING : Intent.NONE}>
              {t(
                "rules.decision.customRuleWins",
                "A custom rule below matches this domain and wins over the settings here. Change that rule to change the result."
              )}{" "}
              <Tag>{preview.custom_rule.type}</Tag> {preview.custom_rule.pattern}
            </Callout>
          )}

          {!preview.feature_enabled && (
            <Callout intent={Intent.WARNING}>
              {t("rules.decision.featureOff", "Domain decisions are off for this profile, so this lookup does not change live DNS behavior.")}
            </Callout>
          )}

          {(actions.forceBlock || actions.forceAllow || actions.restoreAutomatic) && (
            <div className="flex flex-wrap gap-2">
              {actions.forceBlock && (
                <Button
                  intent={Intent.DANGER}
                  loading={savingOverride}
                  disabled={!canSaveDomainDecision(ui)}
                  onClick={() => void saveOverride("BLOCK")}
                  text={t("rules.decision.forceBlock", "Force block")}
                />
              )}
              {actions.forceAllow && (
                <Button
                  intent={Intent.SUCCESS}
                  loading={savingOverride}
                  disabled={!canSaveDomainDecision(ui)}
                  onClick={() => void saveOverride("ALLOW")}
                  text={t("rules.decision.forceAllow", "Force allow")}
                />
              )}
              {actions.restoreAutomatic && (
                <Button
                  loading={savingOverride}
                  disabled={!canSaveDomainDecision(ui)}
                  onClick={() => void restoreAutomatic()}
                  text={t("rules.decision.restoreAutomatic", "Restore automatic")}
                />
              )}
            </div>
          )}

          <details className="text-sm">
            <summary className="cursor-pointer bp6-text-muted">{t("rules.decision.details", "Details")}</summary>
            <div className="grid gap-1 mt-2">
              <div>
                {t("rules.decision.observed", "DNS filtering just said")}:{" "}
                {preview.observed_status === "unavailable"
                  ? t("rules.decision.observedUnavailable", "No answer")
                  : verdictLabel(t, preview.observed?.verdict)}
                {preview.observed?.reliability
                  ? ` (${t("rules.decision.reliability", "reliability")}: ${preview.observed.reliability})`
                  : ""}
              </div>
              <div>
                {t("rules.decision.learned", "Learned verdict")}: {verdictLabel(t, preview.learned_verdict)}
              </div>
              <div>
                {t("rules.decision.override", "Manual override")}: {verdictLabel(t, preview.manual_override)}
              </div>
              <div>
                {t("rules.decision.resolutionPath", "How it was decided")}: {pathLabel}
              </div>
            </div>
          </details>
        </div>
      )}

      {config && config.overrides.length > 0 && (
        <div className="mt-6 grid gap-2 text-sm">
          <div className="font-medium">{t("rules.decision.overridesTitle", "Manually set by you")}</div>
          {config.overrides.map((row) => (
            <div key={`o-${row.domain}`} className="flex flex-wrap items-center gap-2">
              <span className="flex-1 min-w-40">{row.domain}</span>
              <Tag intent={row.verdict === "BLOCK" ? Intent.DANGER : Intent.SUCCESS}>
                {verdictLabel(t, row.verdict)}
              </Tag>
              <Button
                size="small"
                loading={removingOverride === row.domain}
                onClick={() => void removeOverrideRow(row.domain)}
                text={t("rules.decision.restoreAutomatic", "Restore automatic")}
              />
            </div>
          ))}
        </div>
      )}

      {config && (
        <div className="mt-6 grid gap-2 text-sm">
          <div className="font-medium">
            {t("rules.decision.recentLearnedTitle", "Recently learned")}
            <span className="bp6-text-muted font-normal">
              {" · "}
              {t("rules.decision.learnedTotal", "{{count}} learned in total", { count: config.learned_total })}
              {config.learned_total > 20
                ? ` · ${t("rules.decision.recentLearnedOnly", "list shows at most the latest {{count}}", { count: 20 })}`
                : ""}
            </span>
          </div>
          {config.learned_total === 0 ? (
            <div className="bp6-text-muted">{t("rules.decision.recentLearnedEmpty", "Nothing learned yet.")}</div>
          ) : recentLearned.length === 0 ? (
            <div className="bp6-text-muted">
              {t("rules.decision.recentLearnedNoMatch", "No match in the recently learned list. Press Look up to check any domain.")}
            </div>
          ) : (
            recentLearned.map((row) => (
              <div key={`l-${row.domain}`} className="flex flex-wrap items-center gap-2">
                <span className="flex-1 min-w-40">{row.domain}</span>
                <Tag intent={row.verdict === "BLOCK" ? Intent.DANGER : Intent.SUCCESS}>
                  {verdictLabel(t, row.verdict)}
                </Tag>
                <span className="bp6-text-muted">{new Date(row.learned_at * 1000).toLocaleString(i18n.language)}</span>
              </div>
            ))
          )}
        </div>
      )}
    </Card>
  );
};
