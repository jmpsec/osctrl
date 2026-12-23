import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import { LineChart, ScatterChart } from 'echarts/charts';
import {
  DataZoomInsideComponent,
  GridComponent,
  MarkPointComponent,
  TooltipComponent,
} from 'echarts/components';
import { use as registerModules, type EChartsType } from 'echarts/core';
import { useTranslation } from 'react-i18next';
import { Button } from '$/components/atoms/Button';
import { prefersReducedMotion } from '$/components/charts/chart-utils';
import { EChart } from '$/components/charts/EChart';
import { useLocale } from '$/i18n/useLocale';
import { cn } from '$/lib/cn';
import {
  activityPoints,
  buildActivityOption,
  CATEGORIES,
  clampZoom,
  formatHour,
  groupEvents,
  PLOT_INSET,
  timeTicks,
  zoomBetween,
  type ActivityInterval,
  type MarkerKind,
} from './activity-chart-option';
import { activityWindow, type ActivityEvents, type TimeRange } from './activity-events';
import type { ActivitySeries, ChartCategory, ChartPalette } from './DashboardPage';

// Register only what this chart uses so the rest of ECharts is tree-shaken.
registerModules([
  LineChart,
  ScatterChart,
  GridComponent,
  TooltipComponent,
  DataZoomInsideComponent,
  MarkPointComponent,
]);

// Shorter drags are treated as clicks.
const MIN_DRAG_PX = 5;
const EVENTS_PER_STEP = 100;
const MARKER_KINDS: MarkerKind[] = ['query', 'carve', 'config', 'mixed'];
const DISCLOSURE = 'text-xs text-[color:var(--text-3)] min-w-0 open:basis-full';
const SUMMARY = [
  'w-fit cursor-pointer rounded-sm font-medium hover:text-[color:var(--text-1)]',
  'focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--accent)]',
].join(' ');
const SCROLL_AREA = [
  'mt-2 max-h-56 overflow-auto rounded-md border border-[color:var(--border)]',
  'focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--accent)]',
].join(' ');

export interface ActivityLineChartProps {
  series: ActivitySeries;
  intervalLabel: ActivityInterval;
  palette: ChartPalette;
  /** From useActivityEvents. Leave out to draw the activity without markers. */
  events?: ActivityEvents;
  /** Explains an empty chart. Activity already loaded stays visible either way. */
  status?: 'loading' | 'ready' | 'error';
  /** Dims every other category, such as while its legend entry is hovered. */
  focused?: ChartCategory | null;
}

export default function ActivityLineChart({
  series,
  intervalLabel,
  palette,
  events,
  status = 'ready',
  focused = null,
}: ActivityLineChartProps) {
  const { t } = useTranslation();
  const rootRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<EChartsType | null>(null);
  const hoveredIndexRef = useRef<number | undefined>(undefined);
  const stopDragRef = useRef<(() => void) | null>(null);
  const [requestedZoom, setRequestedZoom] = useState<TimeRange | null>(null);
  const [selection, setSelection] = useState<{ left: number; width: number } | null>(null);

  const [zoomedInterval, setZoomedInterval] = useState(intervalLabel);
  if (zoomedInterval !== intervalLabel) {
    setZoomedInterval(intervalLabel);
    setRequestedZoom(null);
  }

  const items = events?.items;
  const { option, window: timeWindow, zoom, groups } = useMemo(() => {
    const now = Date.now();
    const window = activityWindow(intervalLabel, now);
    const zoom = clampZoom(requestedZoom, window);
    const groups = groupEvents(items ?? [], window);
    return {
      window,
      zoom,
      groups,
      option: buildActivityOption({
        series,
        interval: intervalLabel,
        palette,
        now,
        animate: !prefersReducedMotion(),
        t,
        zoom,
        groups,
        focused,
      }),
    };
  }, [series, intervalLabel, palette, items, requestedZoom, focused, t]);

  const chartEvents = useMemo(
    () => ({
      updateAxisPointer: (event: { dataIndex?: number }) => {
        hoveredIndexRef.current = event.dataIndex;
      },
    }),
    [],
  );

  useEffect(() => {
    // Redrawing drops the hover markers, and ECharts does not restore them
    // until the pointer reaches another point. The dashboard refreshes on a
    // timer, so put them back under a resting pointer.
    if (hoveredIndexRef.current !== undefined) {
      chartRef.current?.dispatchAction({
        type: 'highlight',
        seriesId: Object.keys(palette),
        dataIndex: hoveredIndexRef.current,
      });
    }
  }, [option, palette]);

  useEffect(() => () => stopDragRef.current?.(), []);

  function changeZoom(next: TimeRange | null) {
    // The hovered point is no longer where the pointer is.
    hoveredIndexRef.current = undefined;
    chartRef.current?.dispatchAction({ type: 'updateAxisPointer', currTrigger: 'leave' });
    setRequestedZoom(next);
  }

  // Touch keeps scrolling the page; the same details are in the lists below.
  function startDrag(event: ReactPointerEvent<HTMLElement>) {
    const chart = chartRef.current;
    if (!chart || event.button !== 0 || event.pointerType === 'touch') return;
    const { left, top } = event.currentTarget.getBoundingClientRect();
    const start = event.clientX - left;
    if (!chart.containPixel('grid', [start, event.clientY - top])) return;

    stopDragRef.current?.();
    const width = chart.getWidth();
    const position = (moved: PointerEvent) => Math.min(Math.max(moved.clientX - left, 0), width);
    const isDrag = (end: number) => Math.abs(end - start) >= MIN_DRAG_PX;
    const listeners = new AbortController();
    const { signal } = listeners;
    const stop = () => {
      listeners.abort();
      stopDragRef.current = null;
      setSelection(null);
    };
    stopDragRef.current = stop;

    window.addEventListener('pointermove', (moved) => {
      const end = position(moved);
      setSelection(isDrag(end)
        ? { left: Math.min(start, end), width: Math.abs(end - start) }
        : null);
    }, { signal });
    window.addEventListener('pointerup', (released) => {
      const end = position(released);
      const [a, b] = [start, end].map((x) => Number(chart.convertFromPixel({ xAxisIndex: 0 }, x)));
      stop();
      if (isDrag(end) && Number.isFinite(a) && Number.isFinite(b)) {
        changeZoom(zoomBetween(a, b, timeWindow));
      }
    }, { signal });
    window.addEventListener('pointercancel', stop, { signal });
    window.addEventListener('keydown', (key) => {
      if (key.key === 'Escape') stop();
    }, { signal });
  }

  const visible = zoom ?? timeWindow;
  const inView = ({ time }: { time: number }) => time >= visible.from && time <= visible.to;
  const points = activityPoints(series, timeWindow);
  const visiblePoints = points.filter(inView);
  const zoomLabel = zoom && t('charts.activity.zoomedTo', {
    from: formatHour(zoom.from, intervalLabel),
    to: formatHour(zoom.to, intervalLabel),
  });

  return (
    <div ref={rootRef} tabIndex={-1} className="mt-2 outline-none">
      <figure
        role="img"
        aria-label={t('charts.activity.label')}
        // Time runs left to right in every language, so the captions must too.
        dir="ltr"
        className={cn(
          'relative cursor-crosshair select-none',
          // It would cover the range being selected.
          selection && '[&_.activity-tooltip]:opacity-0!',
        )}
        onPointerDown={startDrag}
      >
        <EChart
          option={option}
          events={chartEvents}
          chartRef={chartRef}
          className="aspect-[5/2] min-h-[220px] w-full"
        />
        {selection && (
          <span
            data-testid="zoom-selection"
            className="pointer-events-none absolute top-0 bottom-4 border-x border-[color:var(--accent)] bg-[color:var(--accent-soft)]"
            style={selection}
          />
        )}
        <figcaption
          className="relative flex items-center justify-between text-xs tabular-nums text-[color:var(--text-3)]"
          style={{ marginLeft: PLOT_INSET.left, marginRight: PLOT_INSET.right }}
        >
          <span>{zoom ? formatHour(zoom.from, intervalLabel) : t(`charts.activity.ago.${intervalLabel}`)}</span>
          {timeTicks(visible, zoom !== null && intervalLabel === '7d').map(({ time, label }) => (
            <span
              key={time}
              className="absolute hidden -translate-x-1/2 whitespace-nowrap md:block"
              style={{ left: `${((time - visible.from) / (visible.to - visible.from)) * 100}%` }}
            >
              {label}
            </span>
          ))}
          <span>{zoom && zoom.to < timeWindow.to ? formatHour(zoom.to, intervalLabel) : t('charts.activity.now')}</span>
        </figcaption>
      </figure>

      {points.length === 0 && (
        <p role="status" className="mt-2 px-2 text-xs text-[color:var(--text-3)]">
          {t(`charts.activity.empty.${status}`)}
        </p>
      )}

      <div className="mt-2 flex min-h-6 flex-wrap items-center justify-between gap-x-4 gap-y-1 px-2 text-xs text-[color:var(--text-3)]">
        <span role="status" className="tabular-nums">{zoomLabel}</span>
        {zoom ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              changeZoom(null);
              // The button is about to go; keep the keyboard position here.
              rootRef.current?.focus({ preventScroll: true });
            }}
          >
            {t('charts.activity.resetZoom')}
          </Button>
        ) : points.length > 0 && (
          <span aria-hidden="true" className="pointer-coarse:hidden">{t('charts.activity.zoomHint')}</span>
        )}
      </div>

      <div className="mt-1 flex flex-wrap items-start gap-x-4 gap-y-2 px-2">
        {events && (
          <EventList
            events={events}
            groups={groups.filter(inView)}
            interval={intervalLabel}
          />
        )}
        {visiblePoints.length > 0 && (
          <DataTable points={visiblePoints} interval={intervalLabel} />
        )}
      </div>
    </div>
  );
}

function MarkerShape({ kind }: { kind: MarkerKind }) {
  return (
    <svg aria-hidden="true" viewBox="0 0 8 8" className="size-2 shrink-0 fill-[color:var(--text-3)]">
      {kind === 'query' && <circle cx="4" cy="4" r="4" />}
      {kind === 'carve' && <path d="M4 0 8 4 4 8 0 4Z" />}
      {kind === 'config' && <path d="M0 0h8v8H0Z" />}
      {kind === 'mixed' && <path d="M4 0 8 8H0Z" />}
    </svg>
  );
}

function EventList({
  events,
  groups,
  interval,
}: {
  events: ActivityEvents;
  groups: ReturnType<typeof groupEvents>;
  interval: ActivityInterval;
}) {
  const { t } = useTranslation();
  const { formatNumber, formatDateTime } = useLocale();
  const [open, setOpen] = useState(false);
  const [limit, setLimit] = useState(EVENTS_PER_STEP);
  const { status, ownEntriesOnly, completeSince } = events;
  const shown = groups.flatMap((group) => group.events).sort((a, b) => b.time - a.time);

  const notices = [
    status === 'loading' && t('charts.activity.eventsLoading'),
    status === 'error' && t('charts.activity.eventsError'),
    status === 'ready' && shown.length === 0 && t('charts.activity.eventsEmpty'),
    ownEntriesOnly && t('charts.activity.ownEntriesOnly'),
    completeSince !== null && t('charts.activity.eventsIncomplete', {
      time: formatDateTime(new Date(completeSince), { dateStyle: 'medium', timeStyle: 'short' }),
    }),
  ].filter((notice) => notice !== false);

  return (
    <>
      {(notices.length > 0 || groups.length > 0) && (
        <div className="flex basis-full flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[color:var(--text-3)]">
          {MARKER_KINDS.filter((kind) => groups.some((group) => group.kind === kind)).map((kind) => (
            <span key={kind} className="flex items-center gap-1.5">
              <MarkerShape kind={kind} />
              {t(`charts.activity.kind.${kind}`)}
            </span>
          ))}
          {notices.map((notice) => <span key={notice}>{notice}</span>)}
        </div>
      )}
      {shown.length > 0 && (
        <details className={DISCLOSURE} onToggle={(event) => setOpen(event.currentTarget.open)}>
          <summary className={SUMMARY}>
            {t('charts.activity.eventList', { total: formatNumber(shown.length) })}
          </summary>
          {open && (
            <div
              role="region"
              aria-label={t('charts.activity.eventListLabel')}
              tabIndex={0}
              className={SCROLL_AREA}
            >
              <ul className="divide-y divide-[color:var(--border)]">
                {shown.slice(0, limit).map((event) => (
                  <li key={event.id} className="px-3 py-1.5">
                    <div className="flex flex-wrap items-center gap-x-2">
                      <MarkerShape kind={event.kind} />
                      <span className="font-medium text-[color:var(--text-1)]">
                        {t(`charts.activity.kind.${event.kind}`)}
                      </span>
                      {event.username && <bdi className="wrap-anywhere">{event.username}</bdi>}
                      <time
                        dateTime={new Date(event.time).toISOString()}
                        className="ms-auto tabular-nums"
                      >
                        {formatHour(event.time, interval)}
                      </time>
                    </div>
                    <div className="wrap-anywhere text-[color:var(--text-2)]">
                      {/* SQL and paths read left to right in every language. */}
                      <bdi dir="ltr">{event.detail}</bdi>
                    </div>
                  </li>
                ))}
              </ul>
              {shown.length > limit && (
                <div className="p-2">
                  <Button variant="ghost" size="sm" onClick={() => setLimit(limit + EVENTS_PER_STEP)}>
                    {t('charts.activity.showMoreEvents')}
                  </Button>
                </div>
              )}
            </div>
          )}
        </details>
      )}
    </>
  );
}

function DataTable({
  points,
  interval,
}: {
  points: ReturnType<typeof activityPoints>;
  interval: ActivityInterval;
}) {
  const { t } = useTranslation();
  const { formatNumber } = useLocale();
  const [open, setOpen] = useState(false);

  return (
    <details className={DISCLOSURE} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary className={SUMMARY}>{t('charts.activity.dataTable')}</summary>
      {open && (
        <div
          role="region"
          aria-label={t('charts.activity.dataTableLabel')}
          tabIndex={0}
          className={SCROLL_AREA}
        >
          <table className="w-full tabular-nums">
            <thead className="sticky top-0 bg-[color:var(--bg-3)]">
              <tr>
                <th scope="col" className="px-3 py-1.5 text-start font-medium">
                  {t('charts.activity.hour')}
                </th>
                {CATEGORIES.map(({ key }) => (
                  <th key={key} scope="col" className="px-3 py-1.5 text-end font-medium">
                    {t(`charts.activity.category.${key}`)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-[color:var(--border)]">
              {points.map(({ time, values }) => (
                <tr key={time}>
                  <th scope="row" className="whitespace-nowrap px-3 py-1 text-start font-normal">
                    {formatHour(time, interval)}
                  </th>
                  {values.map((value, category) => (
                    <td
                      key={CATEGORIES[category].key}
                      className="px-3 py-1 text-end text-[color:var(--text-1)]"
                    >
                      {formatNumber(value)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </details>
  );
}
