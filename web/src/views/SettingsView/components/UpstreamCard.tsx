import React, { useState } from "react";
import { Card, Elevation, H5, FormGroup, InputGroup, Button, PopoverNext, Menu, MenuItem } from "@blueprintjs/core";
import { Server } from "lucide-react";
import { useTranslation } from "react-i18next";
import type {  ProfileSettings  } from "../types";
import { usePresetUpstreams } from "../hooks";
import { nextDnsUpstream } from "../../../utils/nextdns";

export interface UpstreamCardProps {
  settings: ProfileSettings;
  setSettings: (settings: ProfileSettings) => void;
}

export const UpstreamCard: React.FC<UpstreamCardProps> = ({ settings, setSettings }) => {
  const { t } = useTranslation();
  const PRESET_UPSTREAMS = usePresetUpstreams();
  const [nextDnsId, setNextDnsId] = useState("");
  const nextDnsUrl = nextDnsUpstream(nextDnsId);

  const upstreamMenu = (
    <Menu className="min-w-96">
      {PRESET_UPSTREAMS.map((preset, i) => (
        <MenuItem
          key={i}
          text={preset.label}
          onClick={() => setSettings({ ...settings, upstream: [preset.url] })}
          labelElement={
            <div className="flex flex-col items-end text-right">
              <span className="text-[9px] opacity-85 max-w-64 truncate" title={preset.url}>
                {preset.url}
              </span>
            </div>
          }
        />
      ))}
    </Menu>
  );

  return (
    <Card elevation={Elevation.ONE} className="dark:bg-gray-900 dark:border-gray-800">
      <H5 className="flex items-center gap-2 mb-4 font-bold">
        <Server size={18} className="text-blue-500" /> {t("settings.upstreamTitle")}
      </H5>
      <FormGroup label={`DoH (https://) / DoT (tls://) / DNS Stamp (sdns://) / ${t("settings.classicDns")}`}>
        <InputGroup
          fill
          placeholder="https://... | tls://... | sdns://... | 1.1.1.1"
          value={settings.upstream?.[0] || ""}
          onChange={(e) => setSettings({ ...settings, upstream: [e.target.value] })}
          onFocus={(e) => e.target.select()}
          rightElement={
            <PopoverNext content={upstreamMenu} placement="bottom-end" animation="minimal" arrow={false}>
              <Button variant="minimal" icon="chevron-down" />
            </PopoverNext>
          }
        />
      </FormGroup>
      <p className="text-xs opacity-60">{t("settings.upstreamDesc")}</p>
      <FormGroup className="mt-4" label={t("settings.nextDnsId", "NextDNS configuration ID")}
        helperText={t("settings.nextDnsHelp", "Enter your NextDNS configuration ID to populate the upstream URL, then save this profile. Local rules and DNS cache still apply.")}>
        <div className="flex flex-wrap items-center gap-2">
          <InputGroup
            value={nextDnsId}
            autoComplete="off"
            placeholder="abcdef"
            onChange={(e) => setNextDnsId(e.target.value)}
          />
          <Button
            text={t("settings.nextDnsUse", "Use NextDNS")}
            disabled={!nextDnsUrl}
            onClick={() => {
              if (!nextDnsUrl) return;
              setSettings({ ...settings, upstream: [nextDnsUrl] });
              setNextDnsId("");
            }}
          />
        </div>
      </FormGroup>
    </Card>
  );
};
