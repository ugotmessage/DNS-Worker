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
  failDomainDecisionTest,
  setDomainDecisionInput,
} from "../utils/domainDecisionUi";

export interface DomainDecisionCardProps {
  profileId: string;
  settingsOnly?: boolean;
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

export const DomainDecisionCard: React.FC<DomainDecisionCardProps> = ({ profileId, settingsOnly = false }) => {
  const { t } = useTranslation();
  const [config, setConfig] = useState<DomainDecisionConfig | null>(null);
  const [configLoading, setConfigLoading] = useState(true);
  const [configError, setConfigError] = useState<string | null>(null);
  const [savingConfig, setSavingConfig] = useState(false);
  const [enabled, setEnabled] = useState(false);
  const [learningEnabled, setLearningEnabled] = useState(false);
  const [classifierUrl, setClassifierUrl] = useState("");
  const [unknownPolicy, setUnknownPolicy] = useState<"BLOCK" | "FAIL" | "DEFAULT">("BLOCK");
  const [ui, setUi] = useState(createDomainDecisionUiState);
  const [preview, setPreview] = useState<DomainDecisionPreview | null>(null);
  const [savingOverride, setSavingOverride] = useState(false);

  const loadConfig = useCallback(async () => {
    setConfigLoading(true);
    setConfigError(null);
    try {
      const data = await getDomainDecisions(profileId);
      setConfig(data);
      setEnabled(Boolean(data.enabled));
      setLearningEnabled(Boolean(data.learning_enabled));
      setClassifierUrl(data.classifier_url || "");
      setUnknownPolicy(data.unknown_policy === "FAIL" || data.unknown_policy === "DEFAULT" ? data.unknown_policy : "BLOCK");
    } catch (e: unknown) {
      setConfigError(e instanceof Error ? e.message : t("rules.decision.loadFailed", "Failed to load domain decisions"));
    } finally {
      setConfigLoading(false);
    }
  }, [profileId, t]);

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
                "Block locally answers with a block. Return an error gives no answer and does not allow the query; the device may retry or ask another DNS. Follow the default policy uses the profile default policy; an allowed domain is not learned as allowed, so DNS filtering is asked again next time."
              )}
            >
              <HTMLSelect
                value={unknownPolicy}
                onChange={(e) => setUnknownPolicy(e.target.value as "BLOCK" | "FAIL" | "DEFAULT")}
                options={unknownPolicyOptions(
                  t,
                  config?.default_policy === "BLOCK" ? t("settings.blockAll") : t("settings.allowAll")
                )}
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
      <h2 className="bp6-heading m-0 mb-2">{t("rules.decision.title", "Test a domain first")}</h2>
      <p className="bp6-text-muted mt-0 mb-4">
        {t(
          "rules.decision.subtitle",
          "Paste a domain or full URL, then test. Filtering uses the hostname only; URL paths are ignored."
        )}
      </p>

      <form
        className="flex flex-col md:flex-row gap-3 items-stretch md:items-end"
        onSubmit={(e) => {
          e.preventDefault();
          void runTest();
        }}
      >
        <FormGroup
          className="flex-1 mb-0"
          label={t("rules.decision.inputLabel", "Domain or URL")}
          helperText={t("rules.decision.hostnameScope", "Only the hostname is stored. Paths, queries, and fragments are discarded.")}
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
          type="submit"
          size="large"
          intent={Intent.PRIMARY}
          icon={<Search size={16} />}
          loading={ui.phase === "testing"}
          disabled={!ui.input.trim() || ui.phase === "testing"}
          text={t("rules.decision.test", "Test")}
        />
      </form>

      {ui.phase === "empty" && (
        <Callout className="mt-4" title={t("rules.decision.emptyTitle", "No domain tested yet")}>
          {t("rules.decision.emptyDesc", "Enter a domain or URL, then click Test. Testing does not save a manual rule.")}
        </Callout>
      )}

      {ui.phase === "testing" && (
        <div className="mt-4 flex items-center gap-2">
          <Spinner size={16} />
          <span>{t("rules.decision.testing", "Testing hostname...")}</span>
        </div>
      )}

      {ui.phase === "error" && (
        <Callout intent={Intent.DANGER} className="mt-4" title={t("rules.decision.errorTitle", "Test failed")}>
          {ui.error}
        </Callout>
      )}

      {ui.phase === "result" && preview && (
        <div className="mt-4 grid gap-3">
          <Callout intent={Intent.PRIMARY} title={t("rules.decision.resultTitle", "Test result")}>
            <div className="grid gap-1 text-sm">
              <div>
                {t("rules.decision.hostname", "Hostname")}: <strong>{preview.hostname}</strong>
              </div>
              {preview.discarded_path && (
                <div>{t("rules.decision.pathDiscarded", "URL path, query, or fragment was discarded.")}</div>
              )}
              <div>
                {t("rules.decision.observed", "Classifier observation")}:{" "}
                {preview.observed_status === "unavailable"
                  ? t("rules.decision.observedUnavailable", "Unavailable or unknown")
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
                {t("rules.decision.effective", "Effective system action")}: {verdictLabel(t, preview.effective_action)}
              </div>
              <div>
                {t("rules.decision.resolutionPath", "Resolution path")}: {pathLabel}
              </div>
            </div>
          </Callout>

          {preview.custom_rule && (
            <Callout intent={preview.custom_rule_conflict ? Intent.WARNING : Intent.NONE}>
              {t(
                "rules.decision.customRuleWins",
                "An existing custom rule matches this hostname and keeps precedence over domain-decision overrides."
              )}{" "}
              <Tag>{preview.custom_rule.type}</Tag> {preview.custom_rule.pattern}
            </Callout>
          )}

          {!preview.feature_enabled && (
            <Callout intent={Intent.WARNING}>
              {t("rules.decision.featureOff", "Domain decisions are disabled. Live DNS still uses the previous profile behavior.")}
            </Callout>
          )}

          <div className="flex flex-wrap gap-2">
            <Button
              intent={Intent.DANGER}
              loading={savingOverride}
              disabled={!canSaveDomainDecision(ui)}
              onClick={() => void saveOverride("BLOCK")}
              text={t("rules.decision.forceBlock", "Force block")}
            />
            <Button
              intent={Intent.SUCCESS}
              loading={savingOverride}
              disabled={!canSaveDomainDecision(ui)}
              onClick={() => void saveOverride("ALLOW")}
              text={t("rules.decision.forceAllow", "Force allow")}
            />
            <Button
              loading={savingOverride}
              disabled={!canSaveDomainDecision(ui)}
              onClick={() => void restoreAutomatic()}
              text={t("rules.decision.restoreAutomatic", "Restore automatic")}
            />
          </div>
        </div>
      )}

      {config && (config.overrides.length > 0 || config.learned.length > 0) && (
        <div className="mt-6 grid gap-2 text-sm">
          <div className="font-medium">{t("rules.decision.savedTitle", "Saved decisions")}</div>
          {config.overrides.length === 0 && config.learned.length === 0 ? (
            <div className="bp6-text-muted">{t("rules.decision.savedEmpty", "No saved hostname decisions yet.")}</div>
          ) : (
            <ul className="m-0 pl-4">
              {config.overrides.map((row) => (
                <li key={`o-${row.domain}`}>
                  {row.domain} — {t("rules.decision.override", "Manual override")}: {verdictLabel(t, row.verdict)}
                </li>
              ))}
              {config.learned.map((row) => (
                <li key={`l-${row.domain}`}>
                  {row.domain} — {t("rules.decision.learned", "Learned verdict")}: {verdictLabel(t, row.verdict)}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Card>
  );
};
