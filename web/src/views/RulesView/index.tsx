import React, { useEffect } from "react";
import { useLocation } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { clsx } from "clsx";

import type { RulesViewProps } from "./types";
import { CustomRulesSection } from "./components/CustomRulesSection";
import { DomainDecisionCard } from "./components/DomainDecisionCard";
import { useIsMobile } from "../../hooks/useIsMobile";
import { PAGE_CONTAINER_STANDARD } from "../../constants/layout";
import { useStickyHeaderTitle } from "../../layouts/HeaderTitleContext";

/**
 * Route page for custom rules (direct URL). The settings flow opens the
 * same sections in modals instead of navigating here; the anchors below
 * keep old #domain-decision / #custom-rules links landing correctly.
 */
export const RulesView: React.FC<RulesViewProps> = ({
  profileId,
  prefill,
  onPrefillUsed,
  toasterRef,
}) => {
  const { t } = useTranslation();
  const isMobile = useIsMobile();
  const headerTitleRef = useStickyHeaderTitle<HTMLDivElement>(t("rules.title"));
  const location = useLocation();

  useEffect(() => {
    if (location.hash !== "#domain-decision" && location.hash !== "#custom-rules") return;
    const scrollToSection = () =>
      document.getElementById(location.hash.slice(1))?.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    const rafId = window.requestAnimationFrame(scrollToSection);
    const timerId = window.setTimeout(scrollToSection, 400);
    return () => {
      window.cancelAnimationFrame(rafId);
      window.clearTimeout(timerId);
    };
  }, [location.hash]);

  return (
    <div ref={headerTitleRef} className={clsx("md:px-8 w-full min-w-0 mx-auto", PAGE_CONTAINER_STANDARD, isMobile ? "p-1" : "px-8")}>
      <div id="domain-decision" className="scroll-mt-24">
        <DomainDecisionCard profileId={profileId} />
      </div>
      <div id="custom-rules" className="scroll-mt-24">
        <CustomRulesSection
          profileId={profileId}
          prefill={prefill}
          onPrefillUsed={onPrefillUsed}
          toasterRef={toasterRef}
        />
      </div>
    </div>
  );
};
