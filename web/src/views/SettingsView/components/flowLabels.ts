/**
 * Single source of truth for option wording shared between flow-node
 * summaries and the controls inside the panels. Summaries must show the
 * exact option text the user will see after clicking the node, never the
 * raw enum value stored in settings.
 */
export type Translate = (key: string, defaultValue: string) => string;

export const blockModeOptions = (t: Translate) => [
  { value: "NULL_IP", label: `0.0.0.0 / :: (${t("settings.default", "Default")})` },
  { value: "NXDOMAIN", label: `NXDOMAIN (${t("settings.NXDOMAIN", "Domain does not exist")})` },
  { value: "NODATA", label: `NODATA (${t("settings.NODATA", "Empty answer")})` },
  { value: "CUSTOM_IP", label: t("settings.customIP", "Custom IP") }
];

export const blockModeLabel = (t: Translate, mode: string | undefined): string => {
  const options = blockModeOptions(t);
  return (options.find((option) => option.value === (mode || "NULL_IP")) || options[0]).label;
};

/**
 * Options for "when DNS filtering has no answer". The DEFAULT option
 * carries the profile's current default-policy text so the user sees
 * what following it means right now; summaries and the select share
 * this helper, so the wording is identical in both places.
 */
export const unknownPolicyOptions = (t: Translate, defaultPolicyLabel: string) => [
  { value: "BLOCK", label: t("dnsManagement.unknownBlock", "Block locally") },
  { value: "FAIL", label: t("dnsManagement.unknownFail", "Return an error (SERVFAIL)") },
  {
    value: "DEFAULT",
    label: `${t("dnsManagement.unknownDefault", "Follow the default policy")}${t("dnsManagement.unknownDefaultSuffix", " (currently: {{policy}})").replace("{{policy}}", defaultPolicyLabel)}`
  }
];

export const unknownPolicyLabel = (
  t: Translate,
  policy: string | undefined,
  defaultPolicyLabel: string
): string => {
  const options = unknownPolicyOptions(t, defaultPolicyLabel);
  return (options.find((option) => option.value === (policy || "BLOCK")) || options[0]).label;
};
