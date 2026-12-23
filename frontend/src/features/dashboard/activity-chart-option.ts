import type { TFunction } from 'i18next';
import type { LineSeriesOption, ScatterSeriesOption } from 'echarts/charts';
import type {
  DataZoomComponentOption,
  GridComponentOption,
  MarkPointComponentOption,
  TooltipComponentOption,
} from 'echarts/components';
import type { ComposeOption } from 'echarts/core';
import { element, TOOLTIP_PANEL } from '$/components/charts/chart-utils';
import { formatLocaleDateTime, formatLocaleNumber } from '$/i18n/useLocale';
import {
  activityWindow,
  HOUR_MS,
  hourOf,
  type ActivityEvent,
  type ActivityEventKind,
  type TimeRange,
} from './activity-events';
import type { ActivityCounts, ActivitySeries, ChartCategory, ChartPalette } from './DashboardPage';

export type ActivityInterval = '12h' | '24h' | '7d';
export type ActivityChartOption = ComposeOption<
  | LineSeriesOption
  | ScatterSeriesOption
  | GridComponentOption
  | TooltipComponentOption
  | DataZoomComponentOption
  | MarkPointComponentOption
>;

export const CATEGORIES: Array<{ key: ChartCategory; source: ActivityCounts }> = [
  { key: 'status', source: 'status' },
  { key: 'result', source: 'result' },
  { key: 'config', source: 'config' },
  { key: 'query', source: 'query' },
  { key: 'error', source: 'statusError' },
];

export type MarkerKind = ActivityEventKind | 'mixed';

// Shape tells the kinds apart. The hues are already taken by the series.
export const MARKER_SYMBOLS: Record<MarkerKind, string> = {
  query: 'circle',
  carve: 'diamond',
  config: 'rect',
  mixed: 'triangle',
};

export interface EventGroup {
  /** Start of the hour. */
  time: number;
  kind: MarkerKind;
  events: ActivityEvent[];
}

/** Groups events by the hour they fall in, so an hour gets a single marker. */
export function groupEvents(events: ActivityEvent[], range: TimeRange): EventGroup[] {
  const hours = new Map<number, ActivityEvent[]>();
  for (const event of events) {
    const hour = hourOf(event.time);
    if (hour < range.from || hour > range.to) continue;
    const group = hours.get(hour);
    if (group) group.push(event);
    else hours.set(hour, [event]);
  }
  return [...hours]
    .sort(([a], [b]) => a - b)
    .map(([time, group]) => ({
      time,
      kind: group.every(({ kind }) => kind === group[0].kind) ? group[0].kind : 'mixed',
      events: group,
    }));
}

/**
 * Turns the two ends of a drag into whole hours covering everything selected,
 * or null when that is no narrower than the window.
 */
export function zoomBetween(a: number, b: number, window: TimeRange): TimeRange | null {
  const clamp = (time: number) => Math.min(Math.max(time, window.from), window.to);
  let from = hourOf(clamp(Math.min(a, b)));
  let to = Math.ceil(clamp(Math.max(a, b)) / HOUR_MS) * HOUR_MS;
  if (from === to) {
    if (to < window.to) to += HOUR_MS;
    else from -= HOUR_MS;
  }
  return from <= window.from && to >= window.to ? null : { from, to };
}

/** Keeps a zoom inside a window that has since moved on; null once it has left. */
export function clampZoom(zoom: TimeRange | null, window: TimeRange): TimeRange | null {
  if (!zoom || zoom.to <= window.from) return null;
  return zoomBetween(zoom.from, zoom.to, window);
}

/**
 * The counts inside the window, oldest first, each at the time its own bucket
 * starts. Hours the server has not reported, as when a refresh has failed since,
 * have no point.
 */
export function activityPoints(series: ActivitySeries, window: TimeRange) {
  const count = Math.max(...CATEGORIES.map(({ source }) => series[source].length));
  return Array.from({ length: count }, (_, index) => ({
    time: series.start + index * series.bucketMs,
    values: CATEGORIES.map(({ source }) => series[source][index] ?? 0),
  })).filter(({ time }) => time >= window.from && time <= window.to);
}

export function formatHour(time: number, interval: ActivityInterval): string {
  return formatLocaleDateTime(new Date(time), {
    ...(interval === '7d' ? { weekday: 'short', month: 'short', day: 'numeric' } : {}),
    hour: 'numeric',
    minute: '2-digit',
  });
}

const TICK_HOURS = [1, 2, 3, 6, 12, 24];
const MAX_TICKS = 6;
// Closer to an end than this, a time would run into the caption there. A zoomed
// week has the longer captions, with a date and an hour.
const TICK_EDGE = 0.2;
const DATED_TICK_EDGE = 0.3;

/** Round local times to label between the two ends of the visible range. */
export function timeTicks(
  { from, to }: TimeRange,
  datedEnds = false,
): Array<{ time: number; label: string }> {
  const edge = datedEnds ? DATED_TICK_EDGE : TICK_EDGE;
  const hours = (to - from) / HOUR_MS;
  const step = TICK_HOURS.find((size) => hours / size <= MAX_TICKS) ?? 24;
  const ticks = [];
  for (let time = from; time <= to; time += HOUR_MS) {
    const position = (time - from) / (to - from);
    if (position < edge || position > 1 - edge) continue;
    const date = new Date(time);
    if (date.getHours() % step !== 0) continue;
    ticks.push({
      time,
      label: formatLocaleDateTime(date, step === 24
        ? { weekday: 'short', day: 'numeric' }
        : { hour: 'numeric', minute: '2-digit' }),
    });
  }
  return ticks;
}

/** Lets the chart hide its tooltip while a range is being dragged. */
const ACTIVITY_TOOLTIP = 'activity-tooltip';
const TOOLTIP_EVENTS = 4;
const TOOLTIP_DETAIL_LENGTH = 90;

// Built from DOM nodes rather than an HTML string: audit text is untrusted, and
// the palette is read back from localStorage.
function renderTooltip(
  heading: string,
  values: Array<{ label: string; color: string; value: number }>,
  events: ActivityEvent[],
  t: TFunction,
): HTMLElement {
  const muted = 'text-[color:var(--chart-tooltip-muted)]';
  const strong = 'text-[color:var(--chart-tooltip-foreground)]';
  const root = element('div', 'min-w-40 px-3 py-2.5 font-sans');
  root.append(element('div', `mb-2 text-xs font-medium ${muted}`, heading));
  const list = element('div', 'space-y-1.5');
  for (const { label, color, value } of values) {
    const row = element('div', 'flex items-center justify-between gap-5 text-xs');
    const name = element('span', `flex items-center gap-2 ${muted}`);
    const swatch = element('span', 'size-1.5 rounded-full');
    swatch.style.backgroundColor = color;
    name.append(swatch, label);
    row.append(
      name,
      element('span', `font-semibold tabular-nums ${strong}`, formatLocaleNumber(value)),
    );
    list.append(row);
  }
  root.append(list);

  if (events.length > 0) {
    const section = element(
      'div',
      'mt-2.5 max-w-64 space-y-1.5 whitespace-normal border-t border-[color:var(--chart-tooltip-border)] pt-2 text-xs',
    );
    for (const { kind, username, detail } of events.slice(0, TOOLTIP_EVENTS)) {
      const row = element('div', '');
      const title = element('div', `wrap-anywhere font-medium ${strong}`, t(`charts.activity.kind.${kind}`));
      if (username) title.append(element('span', `font-normal ${muted}`, ` · ${username}`));
      const shown = detail.length > TOOLTIP_DETAIL_LENGTH
        ? `${detail.slice(0, TOOLTIP_DETAIL_LENGTH)}…`
        : detail;
      row.append(title, element('div', `wrap-anywhere ${muted}`, shown));
      section.append(row);
    }
    if (events.length > TOOLTIP_EVENTS) {
      section.append(element('div', muted, t('charts.activity.moreEvents', {
        total: formatLocaleNumber(events.length - TOOLTIP_EVENTS),
      })));
    }
    root.append(section);
  }
  return root;
}

// Beyond this many hours, a count under every marker would run together.
const MAX_LABELLED_HOURS = 24;
/** Space beside the plot. The captions under it use the same insets. */
export const PLOT_INSET = { left: 40, right: 12 };
// Events sit in a strip under the baseline, clear of the data.
const EVENT_OFFSET = 15;
const DIMMED = 0.15;

// Fades a layer towards its base. A color that is not a plain hex value, which
// only a hand-edited palette can hold, stays flat.
function layerFill(color: string) {
  if (!/^#[0-9a-f]{6}$/i.test(color)) return color;
  return {
    type: 'linear' as const,
    x: 0, y: 0, x2: 0, y2: 1,
    colorStops: [
      { offset: 0, color: `${color}8c` },
      { offset: 1, color: `${color}1f` },
    ],
  };
}

/**
 * Maps dashboard activity onto an ECharts option: a stacked area per category,
 * with hours that reported errors as dots on the baseline. Errors are already
 * counted in the status logs, so stacking them would count them twice.
 *
 * Neutral colors are CSS variables, which the SVG renderer writes through as
 * attributes, so the chart follows theme changes without a redraw. The canvas
 * renderer cannot resolve them.
 */
export function buildActivityOption({
  series,
  interval,
  palette,
  now,
  animate,
  t,
  zoom = null,
  groups = [],
  focused = null,
}: {
  series: ActivitySeries;
  interval: ActivityInterval;
  palette: ChartPalette;
  now: number;
  animate: boolean;
  t: TFunction;
  zoom?: TimeRange | null;
  groups?: EventGroup[];
  /** Dims every other category. */
  focused?: ChartCategory | null;
}): ActivityChartOption {
  const window = activityWindow(interval, now);
  const points = activityPoints(series, window);
  const visible = zoom ?? window;
  const labelled = (visible.to - visible.from) / HOUR_MS <= MAX_LABELLED_HOURS;
  const markerCount = (count: number) => (
    count > 9 ? `${formatLocaleNumber(9)}+` : count > 1 ? formatLocaleNumber(count) : ''
  );
  const dotSize = labelled ? 7 : 5;
  const eventBottom = labelled ? 34 : 24;

  return {
    animation: animate,
    animationDuration: 760,
    animationEasing: 'cubicOut',
    animationDurationUpdate: 420,
    grid: { ...PLOT_INSET, top: 12, bottom: groups.length > 0 ? eventBottom : 10 },
    xAxis: { type: 'time', show: false, min: window.from, max: window.to },
    yAxis: {
      type: 'value',
      min: 0,
      minInterval: 1,
      splitNumber: 2,
      axisLabel: {
        color: 'var(--text-3)',
        fontSize: 11,
        fontFamily: 'inherit',
        formatter: (value: number) => formatLocaleNumber(value, { notation: 'compact' }),
      },
      splitLine: { lineStyle: { color: 'var(--border)', width: 1, type: 'solid' } },
    },
    // Only applies the zoom, and rescales the y axis to what is visible. It is
    // disabled as a control so the page keeps its scroll wheel.
    dataZoom: {
      id: 'zoom',
      type: 'inside',
      disabled: true,
      ...(zoom ? { startValue: zoom.from, endValue: zoom.to } : { start: 0, end: 100 }),
    },
    tooltip: {
      ...TOOLTIP_PANEL,
      className: ACTIVITY_TOOLTIP,
      trigger: 'axis',
      axisPointer: {
        type: 'line',
        lineStyle: { color: 'var(--chart-crosshair)', type: 'solid', width: 1 },
      },
      formatter: (params) => {
        const index = (Array.isArray(params) ? params[0] : params)?.dataIndex ?? 0;
        const point = points[index];
        if (!point) return '';
        return renderTooltip(
          formatHour(point.time, interval),
          CATEGORIES.map(({ key }, category) => ({
            label: t(`charts.activity.category.${key}`),
            color: palette[key],
            value: point.values[category],
          })),
          groups.find(({ time }) => time === point.time)?.events ?? [],
          t,
        );
      },
    },
    series: CATEGORIES.map(({ key }, category) => {
      const color = palette[key];
      const opacity = focused === null || focused === key ? 1 : DIMMED;
      const common = { id: key, name: t(`charts.activity.category.${key}`) };
      // Emphasis repeats the base style, because ECharts otherwise derives hover
      // colors by parsing it, which it cannot do for a CSS variable.
      if (key === 'error') {
        const itemStyle = { color, opacity, shadowBlur: 8, shadowColor: color };
        return {
          ...common,
          type: 'scatter' as const,
          clip: false,
          z: 4,
          // Every hour keeps a point, so an index means the same hour in all series.
          symbolSize: ([, , count]: number[]) => (count > 0 ? dotSize : 0),
          itemStyle,
          emphasis: { scale: false, itemStyle },
          data: points.map(({ time, values }) => [time, 0, values[category]]),
        };
      }
      const lineStyle = { color, width: labelled ? 1.5 : 1, opacity };
      const areaStyle = { color: layerFill(color), opacity };
      const itemStyle = { color: 'var(--bg-1)', borderColor: color, borderWidth: 2, opacity };
      return {
        ...common,
        type: 'line' as const,
        stack: 'activity',
        smooth: 0.25,
        // Keeps the curve from overshooting the counts it joins.
        smoothMonotone: 'x' as const,
        symbol: 'circle',
        symbolSize: 7,
        showSymbol: false,
        lineStyle,
        areaStyle,
        itemStyle,
        emphasis: { lineStyle, areaStyle, itemStyle },
        data: points.map(({ time, values }) => [time, values[category]]),
        // Markers need a series to hang on; they do not depend on its data.
        ...(category === 0 && {
          markPoint: {
            silent: true,
            symbolSize: dotSize,
            symbolOffset: [0, EVENT_OFFSET] as [number, number],
            itemStyle: { color: 'var(--text-3)' },
            label: {
              show: labelled,
              position: 'bottom' as const,
              distance: 2,
              color: 'var(--text-2)',
              fontSize: 10,
              fontFamily: 'inherit',
            },
            // The count is set here because a zoom renumbers the markers.
            data: groups.map(({ time, kind, events }) => ({
              name: kind,
              coord: [time, 0],
              symbol: MARKER_SYMBOLS[kind],
              label: { formatter: markerCount(events.length) },
            })),
          },
        }),
      };
    }),
  };
}
