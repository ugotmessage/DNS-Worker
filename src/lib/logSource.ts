/**
 * @file logSource.ts
 * @description Single source of truth for classifying a query log's `reason`
 * string into the user-facing source category shown in logs and statistics:
 * external list, custom rule, learned verdict, DNS filtering, manual
 * override, default policy, paused filtering, cache, or other.
 *
 * Both the backend (SQL filtering / aggregation) and the web UI (badge /
 * filter labels) consume this module so the mapping cannot drift. The SQL
 * CASE expression is generated from the same rule table as the JS classifier.
 *
 * Legacy reason strings (e.g. "External List: ads.example.com",
 * "Domain Decision", "Domain Decision Allow") classify correctly without
 * clearing old logs. A legacy "Domain Decision" block cannot be split into
 * learned vs. live filtering after the fact, so it lands in dns_filtering;
 * new logs carry the path in the reason (see pipeline/decision.ts).
 */

export const LOG_SOURCE_CATEGORIES = [
  "external_list",
  "custom_rule",
  "learned",
  "dns_filtering",
  "manual",
  "default_policy",
  "paused",
  "cache",
  "other",
] as const;

export type LogSourceCategory = (typeof LOG_SOURCE_CATEGORIES)[number];

interface LogSourceRule {
  category: Exclude<LogSourceCategory, "other">;
  /** Reason prefixes belonging to this category. */
  prefixes: string[];
  /** Exact reason strings belonging to this category. */
  exact: string[];
}

/**
 * Ordered rules: earlier categories win. Learned/manual must precede the
 * generic "Domain Decision" DNS-filtering prefix.
 */
const LOG_SOURCE_RULES: LogSourceRule[] = [
  {
    category: "external_list",
    prefixes: ["External List"],
    exact: [],
  },
  {
    category: "custom_rule",
    prefixes: ["Rule:", "Blacklist:", "Custom Rule", "Custom Redirect"],
    exact: ["Whitelist"],
  },
  {
    category: "learned",
    prefixes: ["Domain Decision: Learned", "Domain Decision Allow: Learned"],
    exact: [],
  },
  {
    category: "manual",
    prefixes: ["Domain Decision: Manual", "Domain Decision Allow: Manual"],
    exact: [],
  },
  {
    category: "dns_filtering",
    prefixes: ["Domain Decision", "DNS filtering no answer"],
    exact: ["Upstream Block"],
  },
  {
    category: "default_policy",
    prefixes: [],
    exact: ["Default Policy"],
  },
  {
    category: "paused",
    prefixes: [],
    exact: ["Filtering Paused"],
  },
  {
    category: "cache",
    prefixes: [],
    exact: ["Memory Cache"],
  },
];

export function isLogSourceCategory(value: string | null | undefined): value is LogSourceCategory {
  return !!value && (LOG_SOURCE_CATEGORIES as readonly string[]).includes(value);
}

/** Classify a stored log reason into its source category. */
export function classifyLogReason(reason: string | null | undefined): LogSourceCategory {
  if (!reason) return "other";
  for (const rule of LOG_SOURCE_RULES) {
    if (rule.exact.includes(reason)) return rule.category;
    if (rule.prefixes.some((prefix) => reason.startsWith(prefix))) return rule.category;
  }
  return "other";
}

function sqlLiteral(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/**
 * SQL CASE expression classifying the given reason column, generated from
 * the same rule table as {@link classifyLogReason}. Uses substr() prefix
 * tests instead of LIKE so reason text needs no wildcard escaping.
 */
export function logSourceCaseSql(reasonColumn = "reason"): string {
  const whens = LOG_SOURCE_RULES.map((rule) => {
    const tests = [
      ...rule.exact.map((value) => `${reasonColumn} = ${sqlLiteral(value)}`),
      ...rule.prefixes.map(
        (prefix) => `substr(${reasonColumn}, 1, ${prefix.length}) = ${sqlLiteral(prefix)}`
      ),
    ];
    return `WHEN ${tests.join(" OR ")} THEN ${sqlLiteral(rule.category)}`;
  });
  return `CASE ${whens.join(" ")} ELSE 'other' END`;
}

/** SQL predicate matching one category; returns null for unknown categories. */
export function logSourceFilterSql(
  category: string | null | undefined,
  reasonColumn = "reason"
): string | null {
  if (!isLogSourceCategory(category)) return null;
  return `(${logSourceCaseSql(reasonColumn)} = ${sqlLiteral(category)})`;
}
