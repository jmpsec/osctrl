import type { LineSeriesOption } from 'echarts/charts';
import type { GridComponentOption, TooltipComponentOption } from 'echarts/components';
import type { ComposeOption } from 'echarts/core';
import { activeLocaleTag, formatLocaleNumber } from '$/i18n/useLocale';
import type { ActivityCounts, ActivitySeries, ChartCategory, ChartPalette } from './DashboardPage';

export type ActivityInterval = '12h' | '24h' | '7d';
export type ActivityChartOption = ComposeOption<
  LineSeriesOption | GridComponentOption | TooltipComponentOption
>;

const HOUR_MS = 60 * 60 * 1000;
const INTERVAL_HOURS: Record<ActivityInterval, number> = {
  '12h': 12,
  '24h': 24,
  '7d': 7 * 24,
};

const CATEGORIES: Array<{ key: ChartCategory; label: string; source: ActivityCounts }> = [
  { key: 'status', label: 'Status logs', source: 'status' },
  { key: 'result', label: 'Query results', source: 'result' },
  { key: 'config', label: 'Config', source: 'config' },
  { key: 'query', label: 'Queries', source: 'query' },
  { key: 'error', label: 'Reported errors', source: 'statusError' },
];

function element(tag: string, className: string, text?: string): HTMLElement {
  const node = document.createElement(tag);
  node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// Built from DOM nodes rather than an HTML string: the palette is read back
// from localStorage, so it must not be interpolated into markup.
function renderTooltip(
  date: Date,
  values: Array<{ label: string; color: string; value: number }>,
  interval: ActivityInterval,
): HTMLElement {
  const heading = new Intl.DateTimeFormat(
    activeLocaleTag(),
    interval === '7d'
      ? { weekday: 'short', month: 'short', day: 'numeric' }
      : { hour: 'numeric', minute: '2-digit' },
  ).format(date);

  const root = element('div', 'min-w-40 px-3 py-2.5 font-sans');
  root.append(
    element('div', 'mb-2 text-xs font-medium text-[color:var(--chart-tooltip-muted)]', heading),
  );
  const list = element('div', 'space-y-1.5');
  for (const { label, color, value } of values) {
    const row = element('div', 'flex items-center justify-between gap-5 text-xs');
    const name = element('span', 'flex items-center gap-2 text-[color:var(--chart-tooltip-muted)]');
    const swatch = element('span', 'h-0.5 w-3 rounded-full');
    swatch.style.backgroundColor = color;
    name.append(swatch, label);
    row.append(
      name,
      element(
        'span',
        'font-semibold tabular-nums text-[color:var(--chart-tooltip-foreground)]',
        formatLocaleNumber(value),
      ),
    );
    list.append(row);
  }
  root.append(list);
  return root;
}

/**
 * Maps dashboard activity onto an ECharts option.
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
}: {
  series: ActivitySeries;
  interval: ActivityInterval;
  palette: ChartPalette;
  now: number;
  animate: boolean;
}): ActivityChartOption {
  const pointCount = Math.max(...CATEGORIES.map(({ source }) => series[source].length));
  const timeAt = (index: number) => series.start + index * series.bucketMs;
  // The axis covers the whole interval up to the current hour, so hours with no
  // bucket stay empty instead of the others being stretched over them.
  const currentHour = Math.floor(now / HOUR_MS) * HOUR_MS;

  return {
    animation: animate,
    animationDuration: 760,
    animationEasing: 'cubicOut',
    animationDurationUpdate: 420,
    grid: { top: 12, right: 8, bottom: 8, left: 8 },
    xAxis: {
      type: 'time',
      show: false,
      min: currentHour - (INTERVAL_HOURS[interval] - 1) * HOUR_MS,
      max: currentHour,
    },
    yAxis: {
      type: 'value',
      min: 0,
      minInterval: 1,
      splitNumber: 5,
      axisLabel: { show: false },
      splitLine: {
        showMinLine: false,
        showMaxLine: false,
        lineStyle: { color: 'var(--text-3)', opacity: 0.72, type: [4, 5] },
      },
    },
    tooltip: {
      trigger: 'axis',
      confine: true,
      padding: 0,
      borderWidth: 0,
      axisPointer: {
        type: 'line',
        lineStyle: { color: 'var(--chart-crosshair)', type: 'solid', width: 1 },
      },
      extraCssText: [
        'background:var(--chart-tooltip-background)',
        'border:1px solid var(--chart-tooltip-border)',
        'border-radius:8px',
        'box-shadow:var(--chart-tooltip-shadow)',
        'backdrop-filter:blur(18px) saturate(1.2)',
      ].join(';'),
      formatter: (params) => {
        const index = (Array.isArray(params) ? params[0] : params)?.dataIndex ?? 0;
        return renderTooltip(
          new Date(timeAt(index)),
          CATEGORIES.map(({ key, label, source }) => ({
            label,
            color: palette[key],
            value: series[source][index] ?? 0,
          })),
          interval,
        );
      },
    },
    series: CATEGORIES.map(({ key, label, source }) => {
      const lineStyle = { color: palette[key], width: 2 };
      const itemStyle = { color: 'var(--bg-1)', borderColor: palette[key], borderWidth: 2 };
      return {
        id: key,
        name: label,
        type: 'line' as const,
        smooth: true,
        symbol: 'circle',
        symbolSize: 7,
        showSymbol: false,
        lineStyle,
        itemStyle,
        // Explicit, because ECharts otherwise derives hover colors by parsing
        // the base color, which it cannot do for a CSS variable.
        emphasis: { lineStyle, itemStyle },
        data: Array.from({ length: pointCount }, (_, index) => [
          timeAt(index),
          series[source][index] ?? 0,
        ]),
      };
    }),
  };
}
