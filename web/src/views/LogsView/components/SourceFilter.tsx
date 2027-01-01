import React from "react";
import { PopoverNext, Button, Menu, MenuItem, MenuDivider } from "@blueprintjs/core";
import { Filter } from "lucide-react";
import { useTranslation } from "react-i18next";

export interface SourceFilterProps {
  sourceFilter: string | null;
  setSourceFilter: (val: string | null) => void;
  isMobile: boolean;
}

export const SourceFilter: React.FC<SourceFilterProps> = ({
  sourceFilter,
  setSourceFilter,
  isMobile,
}) => {
  const { t } = useTranslation();

  const filterMenu = (
    <Menu>
      <MenuItem
        icon={sourceFilter === null ? "tick" : undefined}
        text={t("logs.allHandling")}
        onClick={() => setSourceFilter(null)}
      />
      <MenuDivider />
      <MenuItem
        icon={sourceFilter === "nextdns" ? "tick" : undefined}
        text={t("analytics.askedNextDns")}
        onClick={() => setSourceFilter("nextdns")}
      />
      <MenuItem
        icon={sourceFilter === "local" ? "tick" : undefined}
        text={t("analytics.handledLocally")}
        onClick={() => setSourceFilter("local")}
      />
    </Menu>
  );

  const label =
    sourceFilter === "nextdns"
      ? t("analytics.askedNextDns")
      : sourceFilter === "local"
        ? t("analytics.handledLocally")
        : t("logs.allHandling");

  return (
    <PopoverNext content={filterMenu} placement="bottom-start">
      <Button
        icon={<Filter size={14} />}
        rightIcon="caret-down"
        text={label}
        variant="outlined"
        fill={isMobile}
      />
    </PopoverNext>
  );
};
