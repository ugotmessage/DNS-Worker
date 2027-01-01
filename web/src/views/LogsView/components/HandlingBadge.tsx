import React from "react";
import { Tag } from "@blueprintjs/core";
import { useTranslation } from "react-i18next";
import type { LogEntry } from "../types";

export const HandlingBadge: React.FC<{ log: Pick<LogEntry, "decision_source"> }> = ({ log }) => {
  const { t } = useTranslation();
  if (log.decision_source === "nextdns") {
    return <Tag minimal>{t("analytics.askedNextDns")}</Tag>;
  }
  if (log.decision_source === "local") {
    return <Tag minimal>{t("analytics.handledLocally")}</Tag>;
  }
  return <span className="text-xs opacity-50">{t("logs.handlingUnknown")}</span>;
};
