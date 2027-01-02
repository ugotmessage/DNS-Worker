import React from "react";
import { PopoverNext, Button, Menu, MenuItem, MenuDivider } from "@blueprintjs/core";
import { Filter } from "lucide-react";
import { useTranslation } from "react-i18next";
import { LOG_SOURCE_CATEGORIES } from "../../../../../src/lib/logSource";

export interface CategoryFilterProps {
  categoryFilter: string | null;
  setCategoryFilter: (val: string | null) => void;
  isMobile: boolean;
}

/** Filter logs by source category: 外部清單 / 自訂規則 / 已學判定 / DNS 過濾 / … */
export const CategoryFilter: React.FC<CategoryFilterProps> = ({
  categoryFilter,
  setCategoryFilter,
  isMobile,
}) => {
  const { t } = useTranslation();

  const filterMenu = (
    <Menu>
      <MenuItem
        icon={categoryFilter === null ? "tick" : undefined}
        text={t("logs.allCategories")}
        onClick={() => setCategoryFilter(null)}
      />
      <MenuDivider />
      {LOG_SOURCE_CATEGORIES.map((category) => (
        <MenuItem
          key={category}
          icon={categoryFilter === category ? "tick" : undefined}
          text={t(`logs.category.${category}`)}
          onClick={() => setCategoryFilter(category)}
        />
      ))}
    </Menu>
  );

  const label = categoryFilter
    ? t(`logs.category.${categoryFilter}`)
    : t("logs.allCategories");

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
