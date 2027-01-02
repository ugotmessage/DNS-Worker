import React from "react";
import { clsx } from "clsx";
import { useTranslation } from "react-i18next";

import type { FilteringViewProps } from "./types";
import { ExternalListsSection } from "./components/ExternalListsSection";
import { useIsMobile } from "../../hooks/useIsMobile";
import { PAGE_CONTAINER_STANDARD } from "../../constants/layout";
import { useStickyHeaderTitle } from "../../layouts/HeaderTitleContext";

/**
 * Route page for external lists (direct URL). The settings flow opens the
 * same ExternalListsSection in a modal instead of navigating here.
 */
export const FilteringView: React.FC<FilteringViewProps> = ({ profileId, toasterRef }) => {
  const { t } = useTranslation();
  const isMobile = useIsMobile();
  const headerTitleRef = useStickyHeaderTitle<HTMLDivElement>(t("filtering.title"));
  return (
    <div ref={headerTitleRef} className={clsx("md:px-8 w-full min-w-0 mx-auto", PAGE_CONTAINER_STANDARD, isMobile ? "p-1" : "px-8")}>
      <ExternalListsSection profileId={profileId} toasterRef={toasterRef} />
    </div>
  );
};
