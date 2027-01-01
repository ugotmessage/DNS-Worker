import React from "react";
import { FormGroup, HTMLSelect, Divider, InputGroup } from "@blueprintjs/core";
import { useTranslation } from "react-i18next";
import type { ProfileSettings } from "../types";
import { blockModeOptions, unknownPolicyOptions } from "./flowLabels";

export interface DefaultPolicyCardProps {
  settings: ProfileSettings;
  setSettings: (settings: ProfileSettings) => void;
}

/**
 * Panel for the "no answer / blocked" flow node. The panel heading is the
 * node title (rendered by SettingsView), so this component intentionally
 * has no heading of its own — one stage, one name. Every summary field on
 * the node maps to a control label here, verbatim.
 */
export const DefaultPolicyCard: React.FC<DefaultPolicyCardProps> = ({ settings, setSettings }) => {
  const { t } = useTranslation();
  const decisions = settings.domain_decisions || {};

  return (
    <div className="space-y-4">
      <FormGroup label={t("settings.onNoMatch")}>
        <HTMLSelect
          fill
          value={settings.default_policy}
          onChange={(e) => setSettings({ ...settings, default_policy: e.target.value as any })}
        >
          <option value="ALLOW">{t("settings.allowAll")}</option>
          <option value="BLOCK">{t("settings.blockAll")}</option>
        </HTMLSelect>
      </FormGroup>

      <Divider />

      <FormGroup label={t("settings.blockModeTitle")} helperText={t("settings.blockModeDesc")}>
        <HTMLSelect
          fill
          value={settings.block_mode || "NULL_IP"}
          onChange={(e) => setSettings({ ...settings, block_mode: e.target.value as any })}
          options={blockModeOptions(t)}
        />
      </FormGroup>

      {settings.block_mode === "CUSTOM_IP" && (
        <div className="space-y-2 animate-in fade-in slide-in-from-top-1">
          <InputGroup
            placeholder="IPv4: 127.0.0.1"
            value={settings.custom_block_ipv4 || ""}
            onChange={(e) => setSettings({ ...settings, custom_block_ipv4: e.target.value })}
          />
          <InputGroup
            placeholder="IPv6: ::1"
            value={settings.custom_block_ipv6 || ""}
            onChange={(e) => setSettings({ ...settings, custom_block_ipv6: e.target.value })}
          />
        </div>
      )}

      <Divider />

      <FormGroup
        label={t("dnsManagement.unknownPolicy", "When DNS filtering has no answer")}
        helperText={t(
          "dnsManagement.unknownPolicyHelp",
          "Block locally answers with a block. Return an error gives no answer and does not allow the query; the device may retry or ask another DNS. Follow the default policy uses the \u201con no match\u201d setting above; an allowed domain is not learned as allowed, so DNS filtering is asked again next time."
        )}
      >
        <HTMLSelect
          fill
          value={decisions.unknown_policy || "BLOCK"}
          onChange={(e) =>
            setSettings({
              ...settings,
              domain_decisions: {
                ...decisions,
                unknown_policy: e.target.value as "BLOCK" | "FAIL" | "DEFAULT"
              } as ProfileSettings["domain_decisions"]
            })
          }
          options={unknownPolicyOptions(
            t,
            settings.default_policy === "BLOCK" ? t("settings.blockAll") : t("settings.allowAll")
          )}
        />
      </FormGroup>
    </div>
  );
};
