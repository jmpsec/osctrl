import { lazy, Suspense, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { ApiError } from '$/api/client';
import { listNodes } from '$/api/nodes';
import { getNodeActivityTilesBatch } from '$/api/stats';
import { EmptyState } from '$/components/data/EmptyState';
import { Skeleton } from '$/components/data/Skeleton';
import { useLocale } from '$/i18n/useLocale';
import { cn } from '$/lib/cn';
import {
  ACTIVITY_COLORS,
  ACTIVITY_STEPS,
  buildFleetHeatmap,
  FLEET_HEATMAP_MAX_NODES,
  FLEET_HEATMAP_TILE_DAYS,
  isCapped,
  type FleetHeatmapData,
  type FleetHeatmapRow,
} from './fleet-heatmap-data';
import type { FleetHeatmapText } from './fleet-heatmap-option';

// Keeps ECharts out of the main bundle.
const FleetActivityHeatmapChart = lazy(() => import('./FleetActivityHeatmapChart'));

const REFRESH_MS = 60_000;
/** Shared by the name links (h-6) and the chart rows, which must line up. */
const ROW_HEIGHT = 24;
const AXIS_LABEL_EVERY = 6;

const FOCUS_RING =
  'focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[color:var(--accent)]';

async function loadFleetHeatmap(env: string): Promise<FleetHeatmapData> {
  const page = await listNodes({
    env,
    sort: 'lastseen',
    dir: 'desc',
    page: 1,
    pageSize: FLEET_HEATMAP_MAX_NODES,
  });
  const nodes = page.items.slice(0, FLEET_HEATMAP_MAX_NODES);
  const tiles = await getNodeActivityTilesBatch(
    env,
    nodes.map((node) => node.uuid),
    FLEET_HEATMAP_TILE_DAYS,
  );
  return buildFleetHeatmap({ nodes, tiles, totalNodes: page.total_items, now: Date.now() });
}

export interface FleetActivityHeatmapProps {
  /** Environment UUID or name, as used in routes. */
  env: string;
}

/** Hourly events per node over the last 24 hours, one row per node. */
export function FleetActivityHeatmap({ env }: FleetActivityHeatmapProps) {
  const { t } = useTranslation();
  const { formatNumber } = useLocale();
  const [showTable, setShowTable] = useState(false);
  const { data, error, isError, isFetching, refetch } = useQuery({
    // Not under 'nodes' or 'node-tiles-batch': fleet events invalidate those
    // every few seconds, and this must not refresh more than once a minute.
    queryKey: ['fleet-activity-heatmap', env],
    queryFn: () => loadFleetHeatmap(env),
    enabled: !!env,
    staleTime: REFRESH_MS,
    refetchInterval: REFRESH_MS,
    refetchIntervalInBackground: false,
    retry: 1,
  });

  const retryButton = (
    <button
      type="button"
      onClick={() => void refetch()}
      disabled={isFetching}
      className={cn(
        'rounded font-medium text-[color:var(--text-link)] hover:underline disabled:opacity-60',
        FOCUS_RING,
      )}
    >
      {t('charts.fleetHeatmap.retry')}
    </button>
  );

  let body;
  if (!data && isError) {
    const unavailable = error instanceof ApiError && error.status === 503;
    body = (
      <div role="alert">
        <EmptyState
          title={t(unavailable ? 'charts.fleetHeatmap.unavailable' : 'charts.fleetHeatmap.error')}
          description={t(
            unavailable ? 'charts.fleetHeatmap.unavailableHint' : 'charts.fleetHeatmap.errorHint',
          )}
          action={retryButton}
        />
      </div>
    );
  } else if (!data) {
    body = (
      <div role="status" aria-label={t('charts.fleetHeatmap.loading')} className="space-y-1.5 p-4">
        {Array.from({ length: 8 }, (_, index) => (
          <Skeleton key={index} className="h-5 w-full" />
        ))}
      </div>
    );
  } else if (data.rows.length === 0) {
    body = (
      <EmptyState
        title={t('charts.fleetHeatmap.empty')}
        description={t('charts.fleetHeatmap.emptyHint')}
      />
    );
  } else {
    body = (
      <>
        {isError && (
          <div role="alert" className="flex items-center gap-3 px-4 pt-3 text-xs text-[color:var(--text-2)]">
            {t('charts.fleetHeatmap.refreshFailed')}
            {retryButton}
          </div>
        )}
        {showTable ? <HeatmapTable data={data} env={env} /> : <HeatmapGrid data={data} env={env} />}
      </>
    );
  }

  const hasRows = !!data && data.rows.length > 0;
  return (
    <section
      aria-label={t('charts.fleetHeatmap.title')}
      aria-busy={isFetching}
      className="overflow-hidden rounded-lg border border-[color:var(--border)] bg-[color:var(--bg-2)]"
    >
      <div className="flex items-center justify-between gap-4 border-b border-[color:var(--border)] px-4 py-3">
        <div>
          <h2 className="font-display text-sm font-semibold text-[color:var(--text-1)]">
            {t('charts.fleetHeatmap.title')}
          </h2>
          <p className="mt-0.5 text-xs font-medium tabular-nums text-[color:var(--text-3)]">
            {hasRows
              ? `${t('charts.fleetHeatmap.showing', {
                  shown: formatNumber(data.rows.length),
                  total: formatNumber(data.totalNodes),
                })} ${t('charts.fleetHeatmap.checkIns')}`
              : t('charts.fleetHeatmap.subtitle')}
          </p>
        </div>
        {hasRows && (
          <button
            type="button"
            onClick={() => setShowTable((shown) => !shown)}
            className={cn(
              'h-7 shrink-0 rounded border border-[color:var(--border)] px-2 font-medium',
              'text-[color:var(--text-2)] hover:bg-[color:var(--bg-3)] hover:text-[color:var(--text-1)]',
              FOCUS_RING,
            )}
          >
            {/* base.css makes buttons inherit their font, so the size goes here. */}
            <span className="block text-xs">
              {t(showTable ? 'charts.fleetHeatmap.showChart' : 'charts.fleetHeatmap.showTable')}
            </span>
          </button>
        )}
      </div>
      {body}
    </section>
  );
}

function useFormatters() {
  const { formatNumber, formatTime } = useLocale();
  return useMemo(() => {
    const formatCount = (value: number) => `${formatNumber(value)}${isCapped(value) ? '+' : ''}`;
    return {
      formatNumber,
      formatCount,
      formatTotal: (row: FleetHeatmapRow) => {
        if (row.total === null) return null;
        const capped = row.hours.some((value) => value !== null && isCapped(value));
        return `${formatNumber(row.total)}${capped ? '+' : ''}`;
      },
      // Hours start on the UTC hour, which is not :00 in every time zone.
      formatAxisHour: (start: number) => {
        const date = new Date(start);
        return formatTime(
          date,
          date.getMinutes() === 0 ? { hour: 'numeric' } : { hour: 'numeric', minute: '2-digit' },
        );
      },
      formatHour: (start: number) =>
        formatTime(new Date(start), { weekday: 'short', hour: 'numeric', minute: '2-digit' }),
    };
  }, [formatNumber, formatTime]);
}

function HeatmapGrid({ data, env }: { data: FleetHeatmapData; env: string }) {
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { formatNumber, formatCount, formatTotal, formatAxisHour, formatHour } = useFormatters();
  const text = useMemo<FleetHeatmapText>(
    () => ({
      events: t('charts.fleetHeatmap.events'),
      silent: t('charts.fleetHeatmap.silent'),
      noData: t('charts.fleetHeatmap.noData'),
      hourInProgress: t('charts.fleetHeatmap.hourInProgress'),
      formatHour,
      formatCount,
    }),
    [t, formatHour, formatCount],
  );
  const lastColumn = data.hourStarts.length - 1;

  return (
    <div className="p-4">
      {/* Time runs left to right in every language, as in the chart itself. */}
      <div dir="ltr" className="max-h-[504px] overflow-y-auto">
        <div className="grid grid-cols-[min(11rem,32%)_minmax(0,1fr)] gap-x-3">
          <div
            aria-hidden
            className="sticky top-0 z-10 col-span-2 grid h-6 grid-cols-subgrid bg-[color:var(--bg-2)] text-[11px] tabular-nums text-[color:var(--text-3)]"
          >
            <div className="col-start-2 grid grid-cols-24 whitespace-nowrap">
              {data.hourStarts.map((start, column) =>
                column % AXIS_LABEL_EVERY === 0 ? (
                  <span key={start} style={{ gridColumn: `${column + 1} / span 3` }}>
                    {formatAxisHour(start)}
                  </span>
                ) : null,
              )}
              <span className="text-right" style={{ gridColumn: `${lastColumn - 1} / span 3` }}>
                {t('charts.fleetHeatmap.now')}
              </span>
            </div>
          </div>
          <ul aria-label={t('charts.fleetHeatmap.nodes')} className="min-w-0">
            {data.rows.map((row) => {
              const total = formatTotal(row);
              return (
                <li key={row.uuid}>
                  <Link
                    to="/_app/env/$env/nodes/$uuid"
                    params={{ env, uuid: row.uuid }}
                    title={row.name}
                    aria-label={
                      total === null
                        ? t('charts.fleetHeatmap.nodeNoData', { name: row.name })
                        : t('charts.fleetHeatmap.nodeSummary', {
                            name: row.name,
                            total,
                            silent: formatNumber(row.silentHours),
                          })
                    }
                    className={cn(
                      'block h-6 truncate rounded px-1 text-xs/6 font-medium text-[color:var(--text-link)] hover:underline',
                      FOCUS_RING,
                    )}
                  >
                    {row.name}
                  </Link>
                </li>
              );
            })}
          </ul>
          <Suspense
            fallback={
              <div className="animate-pulse rounded bg-[color:var(--bg-3)]" aria-hidden />
            }
          >
            <FleetActivityHeatmapChart
              data={data}
              text={text}
              label={t('charts.fleetHeatmap.chartLabel')}
              rowHeight={ROW_HEIGHT}
              onOpenNode={(uuid) =>
                void navigate({ to: '/_app/env/$env/nodes/$uuid', params: { env, uuid } })
              }
            />
          </Suspense>
        </div>
      </div>
      <HeatmapLegend showNoData={data.rows.some((row) => row.hours.includes(null))} />
    </div>
  );
}

function HeatmapLegend({ showNoData }: { showNoData: boolean }) {
  const { t } = useTranslation();
  const { formatNumber } = useLocale();
  const swatch = 'inline-flex h-3 w-4 items-center justify-center rounded-xs';
  return (
    <div className="mt-3 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs tabular-nums text-[color:var(--text-2)]">
      <span>{t('charts.fleetHeatmap.legend')}</span>
      {showNoData && (
        <span className="inline-flex items-center gap-1.5">
          <span aria-hidden className={swatch} />
          {t('charts.fleetHeatmap.noDataBlank')}
        </span>
      )}
      <span className="inline-flex items-center gap-1.5">
        <span aria-hidden className={swatch}>
          <span className="h-[1.5px] w-2 bg-[color:var(--text-3)]" />
        </span>
        {t('charts.fleetHeatmap.silent')}
      </span>
      {ACTIVITY_STEPS.map((from, step) => {
        const next = ACTIVITY_STEPS[step + 1];
        return (
          <span key={from} className="inline-flex items-center gap-1.5">
            <span aria-hidden className={swatch} style={{ backgroundColor: ACTIVITY_COLORS[step] }} />
            <bdi>
              {next ? `${formatNumber(from)}–${formatNumber(next - 1)}` : `${formatNumber(from)}+`}
            </bdi>
          </span>
        );
      })}
    </div>
  );
}

/** Every value in the chart as text, reachable without a pointer. */
function HeatmapTable({ data, env }: { data: FleetHeatmapData; env: string }) {
  const { t } = useTranslation();
  const { formatCount, formatTotal, formatAxisHour, formatHour } = useFormatters();
  const noData = (
    <>
      <span aria-hidden>—</span>
      <span className="sr-only">{t('charts.fleetHeatmap.noData')}</span>
    </>
  );
  return (
    <div
      role="region"
      aria-label={t('charts.fleetHeatmap.tableLabel')}
      tabIndex={0}
      // Positioned, so it also clips the screen-reader text in its cells.
      className={cn('relative max-h-[560px] overflow-auto', FOCUS_RING)}
    >
      <table className="w-full whitespace-nowrap text-xs tabular-nums text-[color:var(--text-2)]">
        <thead className="sticky top-0 z-10 bg-[color:var(--bg-3)] text-[color:var(--text-3)]">
          <tr className="h-8">
            <th scope="col" className="sticky start-0 bg-[color:var(--bg-3)] px-4 text-start font-medium">
              {t('charts.fleetHeatmap.node')}
            </th>
            <th scope="col" className="px-2 text-end font-medium">
              {t('charts.fleetHeatmap.total')}
            </th>
            {data.hourStarts.map((start) => (
              <th
                key={start}
                scope="col"
                title={formatHour(start)}
                className="px-2 text-end font-medium"
              >
                {formatAxisHour(start)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {data.rows.map((row) => (
            <tr key={row.uuid} className="h-7 border-t border-[color:var(--border)]">
              <th scope="row" className="sticky start-0 bg-[color:var(--bg-2)] px-4 text-start font-medium">
                <Link
                  to="/_app/env/$env/nodes/$uuid"
                  params={{ env, uuid: row.uuid }}
                  title={row.name}
                  className={cn(
                    'block max-w-28 truncate sm:max-w-52 rounded text-[color:var(--text-link)] hover:underline',
                    FOCUS_RING,
                  )}
                >
                  {row.name}
                </Link>
              </th>
              <td className="px-2 text-end font-semibold text-[color:var(--text-1)]">
                {formatTotal(row) ?? noData}
              </td>
              {row.hours.map((value, column) => (
                <td key={data.hourStarts[column]} className="px-2 text-end">
                  {value === null ? noData : formatCount(value)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
