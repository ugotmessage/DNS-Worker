import React from "react";
import { Tag } from "@blueprintjs/core";
import { useTranslation } from "react-i18next";
import { classifyLogReason } from "../../../../../src/lib/logSource";
import type { LogEntry } from "../types";

/** Source category label for a log row (外部清單 / 自訂規則 / 已學判定 / …). */
export const CategoryBadge: React.FC<{ log: Pick<LogEntry, "reason"> }> = ({ log }) => {
  const { t } = useTranslation();
  const category = classifyLogReason(log.reason);
  return (
    <Tag minimal className="shrink-0" title={log.reason || undefined}>
      {t(`logs.category.${category}`)}
    </Tag>
  );
};
