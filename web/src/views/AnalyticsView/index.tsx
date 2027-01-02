import React, { Suspense, lazy } from "react";
import {
  Card,
  Elevation,
  H5,
  Spinner,
  Tag,
  Intent,
  Section,
  OverlayToaster
} from "@blueprintjs/core";
import { MapPin } from "lucide-react";
import { useTranslation } from "react-i18next";
import { clsx } from "clsx";

import { processTrendData } from "./utils";
import { RankTable } from "./components/RankTable";
import { useIsMobile } from "../../hooks/useIsMobile";
import { useAnalyticsData } from "./hooks/useAnalyticsData";
import { AnalyticsRangeSelector } from "./components/AnalyticsRangeSelector";
import { AnalyticsMetricCards } from "./components/AnalyticsMetricCards";
import { ClientActivitySection } from "./components/ClientActivitySection";
import { E2eeUnlockBanner } from "../LogsView/components/E2eeUnlockBanner";
import { UnlockWithRecoveryDialog } from "../LogsView/components/UnlockWithRecoveryDialog";
import { RotatedKeyNotificationDialog } from "../LogsView/components/RotatedKeyNotificationDialog";
import { useLogsE2ee } from "../LogsView/hooks/useLogsE2ee";
import { PAGE_CONTAINER_WIDE } from "../../constants/layout";
import type { DecisionSideView } from "./types";

function sideTotal(side: DecisionSideView): number {
  return side.pass + side.block + side.redirect + side.fail;
}

function DecisionSide({
  title,
  side,
  passLabel,
  blockLabel,
  redirectLabel,
  failLabel,
  totalLabel
}: {
  title: string;
  side: DecisionSideView;
  passLabel: string;
  blockLabel: string;
  redirectLabel: string;
  failLabel: string;
  totalLabel: string;
}) {
  return (
    <div className="rounded-lg border border-gray-100 dark:border-gray-800 p-4">
      <div className="flex items-baseline justify-between gap-3 mb-3">
        <div className="font-semibold dark:text-white">{title}</div>
        <div className="text-sm text-gray-500 dark:text-gray-400">{totalLabel}</div>
      </div>
      <dl className="grid grid-cols-2 gap-2 text-sm">
        <div>
          <dt className="text-gray-500 dark:text-gray-400">{passLabel}</dt>
          <dd className="text-lg font-bold text-green-600 dark:text-green-400">{side.pass.toLocaleString()}</dd>
        </div>
        <div>
          <dt className="text-gray-500 dark:text-gray-400">{blockLabel}</dt>
          <dd className="text-lg font-bold text-red-600 dark:text-red-400">{side.block.toLocaleString()}</dd>
        </div>
        {side.redirect > 0 && (
          <div>
            <dt className="text-gray-500 dark:text-gray-400">{redirectLabel}</dt>
            <dd className="text-lg font-bold text-amber-600 dark:text-amber-400">{side.redirect.toLocaleString()}</dd>
          </div>
        )}
        {side.fail > 0 && (
          <div>
            <dt className="text-gray-500 dark:text-gray-400">{failLabel}</dt>
            <dd className="text-lg font-bold text-gray-700 dark:text-gray-200">{side.fail.toLocaleString()}</dd>
          </div>
        )}
      </dl>
    </div>
  );
}

// Lazy-load chart components so that recharts and react19-simple-maps
// are only fetched when the Analytics page is actually rendered.
const TrendChart = lazy(() =>
  import("./components/TrendChart").then((m) => ({ default: m.TrendChart }))
);
const DestinationMap = lazy(() =>
  import("./components/DestinationMap").then((m) => ({ default: m.DestinationMap }))
);

/** Minimal inline spinner used as fallback while lazy chunks load. */
const ChartFallback = () => (
  <div className="h-64 flex items-center justify-center">
    <Spinner size={30} />
  </div>
);

export interface AnalyticsViewProps {
  profileId: string;
  toasterRef?: React.RefObject<OverlayToaster | null>;
}

export const AnalyticsView: React.FC<AnalyticsViewProps> = ({ profileId, toasterRef }) => {
  const { t } = useTranslation();
  const isMobile = useIsMobile();

  const {
    data,
    loading,
    range,
    setRange,
    customRange,
    setCustomRange,
    accessPointIdFilter,
    setAccessPointIdFilter,
    accessPoints,
    logRetentionDays,
    fetchData,
    reloadLocalAnalytics
  } = useAnalyticsData(profileId, toasterRef);

  const {
    isE2eeEnabled,
    isE2eeUnlocked,
    unlocking,
    recoveryDialogOpen,
    setRecoveryDialogOpen,
    recoveryKeyInput,
    setRecoveryKeyInput,
    recoveryError,
    setRecoveryError,
    rotatedKey,
    setRotatedKey,
    copiedKey,
    handleCopyRotatedKey,
    handleUnlockPasskey,
    handleUnlockRecoveryKey
  } = useLogsE2ee({
    profileId,
    range,
    onUnlocked: () => {
      return reloadLocalAnalytics(range, customRange.start, customRange.end, accessPointIdFilter);
    },
    toasterRef
  });

  const hasEncryptedData = Boolean(
    data &&
      (data.top_allowed?.some((d) => d.domain === "[Encrypted]") ||
        data.top_blocked?.some((d) => d.domain === "[Encrypted]") ||
        data.clients?.some((c) => c.client_ip === "[Encrypted]"))
  );

  if (loading && !data) {
    return (
      <div className="p-20 flex justify-center">
        <Spinner size={50} />
      </div>
    );
  }

  const chartData = processTrendData(data, range, customRange);

  return (
    <div className={clsx(PAGE_CONTAINER_WIDE, "mx-auto space-y-6", isMobile ? "p-0" : "p-6")}>
      {/* Time Range & Access Point Selector */}
      <AnalyticsRangeSelector
        range={range}
        setRange={setRange}
        customRange={customRange}
        setCustomRange={setCustomRange}
        logRetentionDays={logRetentionDays}
        accessPoints={accessPoints}
        accessPointIdFilter={accessPointIdFilter}
        setAccessPointIdFilter={setAccessPointIdFilter}
        loading={loading}
        onApplyCustom={() => {
          setRange("custom");
          fetchData("custom", customRange.start, customRange.end, accessPointIdFilter);
        }}
      />

      {/* E2EE Unlock Banner when records are encrypted and locked */}
      {(isE2eeEnabled || hasEncryptedData) && !isE2eeUnlocked && (
        <E2eeUnlockBanner
          isMobile={isMobile}
          unlocking={unlocking}
          onUnlockPasskey={handleUnlockPasskey}
          onOpenRecoveryDialog={() => {
            setRecoveryError("");
            setRecoveryKeyInput("");
            setRecoveryDialogOpen(true);
          }}
        />
      )}

      {/* Metrics */}
      <AnalyticsMetricCards data={data} />

      {data?.filtering_estimate && (
        <Card elevation={Elevation.ONE} className="dark:bg-gray-900 dark:border-gray-800">
          <H5 className="mb-2 font-bold">{t("analytics.estimateTitle")}</H5>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <div className="text-sm text-gray-500 dark:text-gray-400">{t("analytics.askedRatio")}</div>
              <div className="text-4xl font-bold dark:text-white">
                {data.filtering_estimate.ratio.askedPct.toFixed(1)}%
              </div>
              <div className="text-sm text-gray-500 dark:text-gray-400">
                {t("analytics.askedOf", {
                  asked: data.filtering_estimate.ratio.asked.toLocaleString(),
                  total: data.filtering_estimate.ratio.total.toLocaleString(),
                })}
              </div>
              <div className="mt-3 text-sm font-semibold dark:text-white">{t("analytics.localSplit")}</div>
              <div className="mt-1 space-y-1 text-sm">
                {data.filtering_estimate.ratio.localByCategory.map((row) => (
                  <div key={row.category} className="flex justify-between gap-3">
                    <span className="text-gray-600 dark:text-gray-300">{t(`logs.category.${row.category}`)}</span>
                    <span className="tabular-nums dark:text-white">
                      {row.count.toLocaleString()} · {data.filtering_estimate!.ratio.total > 0
                        ? ((row.count / data.filtering_estimate!.ratio.total) * 100).toFixed(1)
                        : "0.0"}%
                    </span>
                  </div>
                ))}
                {data.filtering_estimate.ratio.unknown > 0 && (
                  <div className="text-gray-500 dark:text-gray-400">
                    {t("analytics.unknownHandling", { count: data.filtering_estimate.ratio.unknown.toLocaleString() })}
                  </div>
                )}
              </div>
            </div>
            <div>
              <div className="flex items-baseline justify-between gap-3">
                <span className="text-sm text-gray-500 dark:text-gray-400">{t("analytics.usageUsed")}</span>
                <span className="text-2xl font-bold dark:text-white">{data.filtering_estimate.usage.used.toLocaleString()}</span>
              </div>
              <div className="flex items-baseline justify-between gap-3 mt-1">
                <span className="text-sm text-gray-500 dark:text-gray-400">{t("analytics.usageProjected")}</span>
                <span className={`text-2xl font-bold ${data.filtering_estimate.usage.risk === "over" ? "text-red-500" : data.filtering_estimate.usage.risk === "near" ? "text-amber-500" : "dark:text-white"}`}>
                  {Math.round(data.filtering_estimate.usage.projected).toLocaleString()}
                </span>
              </div>
              <div className="flex items-baseline justify-between gap-3 mt-1 text-sm">
                <span className="text-gray-500 dark:text-gray-400">
                  {t("analytics.usageLimit")}（{data.filtering_estimate.usage.limitSource === "budget"
                    ? t("analytics.limitBudget")
                    : t("analytics.limitFree", { count: Math.max(1, data.filtering_estimate.usage.urlCount) })}）
                </span>
                <span className="tabular-nums dark:text-white">{data.filtering_estimate.usage.limit.toLocaleString()}</span>
              </div>
              <div className="mt-3 space-y-1 text-sm">
                <div className="flex justify-between gap-3">
                  <span className="text-gray-600 dark:text-gray-300">{t("analytics.monthAvg")}</span>
                  <span className="tabular-nums dark:text-white">{Math.round(data.filtering_estimate.usage.monthAvgDaily).toLocaleString()}</span>
                </div>
                <div className="flex justify-between gap-3">
                  <span className="text-gray-600 dark:text-gray-300">
                    {t("analytics.last7Avg")}（{t("analytics.sampleDays", { days: data.filtering_estimate.usage.sampleDays.toFixed(1) })}）
                  </span>
                  <span className="tabular-nums dark:text-white">{Math.round(data.filtering_estimate.usage.last7AvgDaily).toLocaleString()}</span>
                </div>
              </div>
              <p className={`mt-3 text-sm font-semibold ${data.filtering_estimate.usage.risk === "over" ? "text-red-500" : data.filtering_estimate.usage.risk === "near" ? "text-amber-500" : "text-green-600 dark:text-green-400"}`}>
                {t(`analytics.risk${data.filtering_estimate.usage.risk === "within" ? "Within" : data.filtering_estimate.usage.risk === "near" ? "Near" : data.filtering_estimate.usage.risk === "over" ? "Over" : "Unknown"}`)}
                {data.filtering_estimate.usage.exhaustAt && (
                  <> · {t("analytics.exhaustAt", { date: new Date(data.filtering_estimate.usage.exhaustAt * 1000).toLocaleDateString() })}</>
                )}
              </p>
            </div>
          </div>
          <p className="mt-4 text-sm text-gray-500 dark:text-gray-400">{t("analytics.estimateNote")}</p>
        </Card>
      )}

      {data?.decision_breakdown && (
        <Card elevation={Elevation.ONE} className="dark:bg-gray-900 dark:border-gray-800">
          <H5 className="mb-2 font-bold">{t("analytics.decisionSplit")}</H5>
          <p className="text-sm text-gray-600 dark:text-gray-300">{t("analytics.decisionSplitNote")}</p>
          {data.decision_breakdown.recorded_since ? (
            <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">
              {t("analytics.decisionSplitSince", {
                time: new Date(data.decision_breakdown.recorded_since * 1000).toLocaleString()
              })}
            </p>
          ) : (
            <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">{t("analytics.decisionSplitPending")}</p>
          )}
          <div className="mt-4 grid grid-cols-1 md:grid-cols-2 gap-4">
            <DecisionSide
              title={t("analytics.askedNextDns")}
              side={data.decision_breakdown.nextdns}
              passLabel={t("analytics.decisionPass")}
              blockLabel={t("analytics.decisionBlock")}
              redirectLabel={t("analytics.decisionRedirect")}
              failLabel={t("analytics.decisionFail")}
              totalLabel={t("analytics.decisionTotal", { count: sideTotal(data.decision_breakdown.nextdns).toLocaleString() })}
            />
            <DecisionSide
              title={t("analytics.handledLocally")}
              side={data.decision_breakdown.local}
              passLabel={t("analytics.decisionPass")}
              blockLabel={t("analytics.decisionBlock")}
              redirectLabel={t("analytics.decisionRedirect")}
              failLabel={t("analytics.decisionFail")}
              totalLabel={t("analytics.decisionTotal", { count: sideTotal(data.decision_breakdown.local).toLocaleString() })}
            />
          </div>
        </Card>
      )}

      {data?.block_sources && (
        <Card elevation={Elevation.ONE} className="dark:bg-gray-900 dark:border-gray-800">
          <H5 className="mb-2 font-bold">{t("analytics.blockSources")}</H5>
          <p className="text-sm text-gray-600 dark:text-gray-300">{t("analytics.blockSourcesNote")}</p>
          {data.block_sources.length === 0 ? (
            <p className="mt-3 text-sm text-gray-500 dark:text-gray-400">{t("analytics.blockSourcesEmpty")}</p>
          ) : (
            <div className="mt-4 space-y-2">
              {data.block_sources.map((row) => {
                const total = data.block_sources!.reduce((acc, r) => acc + r.count, 0);
                const pct = total > 0 ? (row.count / total) * 100 : 0;
                return (
                  <div key={row.category} className="flex items-center gap-3 text-sm">
                    <span className="w-28 shrink-0 dark:text-white">{t(`logs.category.${row.category}`)}</span>
                    <div className="flex-1 h-2 rounded bg-gray-100 dark:bg-gray-800 overflow-hidden">
                      <div className="h-full bg-red-400 dark:bg-red-500" style={{ width: `${pct}%` }} />
                    </div>
                    <span className="w-32 shrink-0 text-right tabular-nums dark:text-white">
                      {row.count.toLocaleString()} · {pct.toFixed(1)}%
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      )}

      {(data?.nextdns_urls?.urls?.length || data?.nextdns_quota?.tracked) && (
        <Card elevation={Elevation.ONE} className="dark:bg-gray-900 dark:border-gray-800">
          <H5 className="mb-2 font-bold">{t("analytics.nextdnsUrlVisits")}</H5>
          <p className="text-sm text-gray-600 dark:text-gray-300">{t("analytics.nextdnsUrlVisitsNote")}</p>
          {data.nextdns_urls?.recorded_since ? (
            <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">
              {t("analytics.nextdnsUrlVisitsSince", {
                time: new Date(data.nextdns_urls.recorded_since * 1000).toLocaleString()
              })}
            </p>
          ) : (
            <p className="mt-1 text-sm text-gray-500 dark:text-gray-400">{t("analytics.nextdnsUrlVisitsPending")}</p>
          )}
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-gray-500 dark:text-gray-400">
                  <th className="py-2 pr-3 font-medium">{t("analytics.nextdnsUrl")}</th>
                  <th className="py-2 pr-3 font-medium">{t("analytics.nextdnsRangeVisits")}</th>
                  <th className="py-2 pr-3 font-medium">{t("analytics.nextdnsMonthVisits", { month: data.nextdns_urls?.month || data.nextdns_quota?.month || "" })}</th>
                  <th className="py-2 font-medium">{t("analytics.nextdnsMonthRemaining")}</th>
                </tr>
              </thead>
              <tbody>
                {(data.nextdns_urls?.urls || []).map((row) => (
                  <tr key={row.upstream_url || "unlabeled"} className="border-t border-gray-100 dark:border-gray-800">
                    <td className="py-2 pr-3 break-all dark:text-white">{row.source_name || row.upstream_url || t("analytics.nextdnsUrlUnlabeled")}</td>
                    <td className="py-2 pr-3 font-semibold dark:text-white">{row.range_visits.toLocaleString()}</td>
                    <td className="py-2 pr-3 dark:text-white">{row.month_visits.toLocaleString()} / {row.limit.toLocaleString()}</td>
                    <td className={`py-2 ${row.month_visits >= row.limit * 0.8 ? "text-amber-600 dark:text-amber-400" : "dark:text-white"}`}>
                      {row.remaining.toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-3 text-sm text-gray-500 dark:text-gray-400">{t("analytics.nextdnsQuotaLearning")}</p>
        </Card>
      )}

      {/* Trend Chart */}
      <Card elevation={Elevation.ONE} className="dark:bg-gray-900 dark:border-gray-800 relative">
        <H5 className="mb-4 font-bold flex items-center gap-2">
          {t("analytics.queryTrend")}
          <Tag minimal round>
            {range === "custom" ? t("analytics.custom") : range.toUpperCase()}
          </Tag>
        </H5>
        <Suspense fallback={<ChartFallback />}>
          <TrendChart chartData={chartData} range={range} />
        </Suspense>
      </Card>

      {/* Ranks */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <RankTable
          title={t("analytics.topAllowed")}
          data={data?.top_allowed || []}
          intent={Intent.SUCCESS}
        />
        <RankTable
          title={t("analytics.topBlocked")}
          data={data?.top_blocked || []}
          intent={Intent.DANGER}
        />
      </div>

      {/* Geolocation & Destinations + Client Activity (side-by-side on 2xl+/4K) */}
      <div className="grid gap-6 grid-cols-1 2xl:grid-cols-12 items-start">
        <div className="2xl:col-span-8 min-w-0">
          <Section
            title={t("analytics.destinationDistribution")}
            icon={<MapPin size={16} />}
          >
            <Suspense fallback={<ChartFallback />}>
              <DestinationMap
                destinations={data?.destinations || []}
                profileId={profileId || ""}
                range={range}
                customRange={customRange}
                accessPointId={accessPointIdFilter || undefined}
              />
            </Suspense>
          </Section>
        </div>

        {/* Client Activity */}
        <div className="2xl:col-span-4 min-w-0">
          <ClientActivitySection clients={data?.clients} />
        </div>
      </div>

      {/* Recovery Key Dialog */}
      <UnlockWithRecoveryDialog
        isOpen={recoveryDialogOpen}
        onClose={() => setRecoveryDialogOpen(false)}
        recoveryKeyInput={recoveryKeyInput}
        setRecoveryKeyInput={setRecoveryKeyInput}
        recoveryError={recoveryError}
        unlocking={unlocking}
        onSubmit={handleUnlockRecoveryKey}
      />

      {/* Rotated Key Notification Modal */}
      <RotatedKeyNotificationDialog
        rotatedKey={rotatedKey}
        onClose={() => setRotatedKey(null)}
        copiedKey={copiedKey}
        onCopyKey={handleCopyRotatedKey}
      />
    </div>
  );
};
