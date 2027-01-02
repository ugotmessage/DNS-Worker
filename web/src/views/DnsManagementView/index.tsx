import React from "react";
import { DnsManagementSection, type DnsManagementSectionProps } from "./components/DnsManagementSection";

export { connectivityLabel, filteringLabel, intervalLabel, DnsManagementSection } from "./components/DnsManagementSection";
export type { DnsManagementSectionProps } from "./components/DnsManagementSection";

/** /dns route page: the same shared section the settings-flow modal embeds. */
export const DnsManagementView: React.FC<Omit<DnsManagementSectionProps, "embedded" | "onRegistryChange">> = (props) => (
  <DnsManagementSection {...props} />
);
