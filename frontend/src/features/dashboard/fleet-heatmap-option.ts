import type { CustomSeriesOption } from 'echarts/charts';
import type { GridComponentOption, TooltipComponentOption } from 'echarts/components';
import type { ComposeOption } from 'echarts/core';
import { element, TOOLTIP_PANEL } from '$/components/charts/chart-utils';
import { ACTIVITY_COLORS, activityStep, type FleetHeatmapData } from './fleet-heatmap-data';

export type FleetHeatmapOption = ComposeOption<
  CustomSeriesOption | GridComponentOption | TooltipComponentOption
>;

export interface FleetHeatmapText {
  events: string;
  silent: string;
  noData: string;
  hourInProgress: string;
  formatHour: (start: number) => string;
  formatCount: (value: number) => string;
}

/** Maps a data index, which runs along each row in turn, to its cell. */
export function cellAt(data: FleetHeatmapData, dataIndex: number) {
  const columns = data.hourStarts.length;
  const column = dataIndex % columns;
  const row = data.rows[Math.floor(dataIndex / columns)];
  return row && { row, column, value: row.hours[column] };
}

function renderTooltip(
  data: FleetHeatmapData,
  dataIndex: number,
  text: FleetHeatmapText,
): HTMLElement {
  const root = element('div', 'min-w-40 max-w-72 px-3 py-2.5 font-sans');
  const cell = cellAt(data, dataIndex);
  if (!cell) return root;

  const muted = 'text-xs text-[color:var(--chart-tooltip-muted)]';
  root.append(
    element(
      'div',
      'truncate text-xs font-semibold text-[color:var(--chart-tooltip-foreground)]',
      cell.row.name,
    ),
    element('div', `mt-0.5 ${muted}`, text.formatHour(data.hourStarts[cell.column])),
  );
  if (cell.column === data.hourStarts.length - 1) {
    root.append(element('div', muted, text.hourInProgress));
  }
  const line = element('div', 'mt-2 flex items-center justify-between gap-5 text-xs');
  const strong = 'font-semibold tabular-nums text-[color:var(--chart-tooltip-foreground)]';
  if (cell.value === null) {
    line.append(element('span', strong, text.noData));
  } else if (cell.value === 0) {
    line.append(element('span', strong, text.silent));
  } else {
    line.append(
      element('span', muted, text.events),
      element('span', strong, text.formatCount(cell.value)),
    );
  }
  root.append(line);
  return root;
}

/**
 * Draws the grid as a custom series rather than ECharts' heatmap, which
 * requires a visualMap and can draw only filled cells. Silent hours need a
 * different shape, not just a paler fill.
 */
export function buildFleetHeatmapOption(
  data: FleetHeatmapData,
  text: FleetHeatmapText,
): FleetHeatmapOption {
  return {
    // Rows can change places on a refresh; sliding cells would misread as data.
    animation: false,
    grid: { top: 0, right: 0, bottom: 0, left: 0 },
    xAxis: { type: 'category', show: false, data: data.hourStarts.map(String) },
    yAxis: { type: 'category', show: false, inverse: true, data: data.rows.map((row) => row.uuid) },
    tooltip: {
      ...TOOLTIP_PANEL,
      // The chart scrolls inside its panel and may be one row high, which would
      // clip a tooltip kept within it.
      appendTo: 'body',
      confine: false,
      trigger: 'item',
      formatter: (params) =>
        renderTooltip(data, (Array.isArray(params) ? params[0] : params)?.dataIndex ?? 0, text),
    },
    series: {
      id: 'activity',
      type: 'custom',
      encode: { x: 0, y: 1 },
      data: data.rows.flatMap((row, y) => row.hours.map((_, x) => [x, y])),
      renderItem: (params, api) => {
        const [centerX, centerY] = api.coord([api.value(0), api.value(1)]);
        const [width, height] = api.size!([1, 1]) as number[];
        const x = centerX - width / 2;
        const y = centerY - height / 2;
        const value = cellAt(data, params.dataIndex)?.value ?? null;
        const step = activityStep(value);

        // Covers the gaps as well, so the whole row responds to the pointer.
        const target = {
          type: 'rect' as const,
          shape: { x, y, width, height },
          style: { fill: 'transparent' },
          emphasis: { style: { fill: 'transparent', stroke: 'var(--text-1)', lineWidth: 1 } },
        };
        if (value === null) return { type: 'group', children: [target] };

        const dash = Math.min(8, width / 3);
        const style = { fill: step === null ? 'var(--text-3)' : ACTIVITY_COLORS[step] };
        return {
          type: 'group',
          children: [
            target,
            {
              type: 'rect' as const,
              silent: true,
              shape:
                step === null
                  ? { x: centerX - dash / 2, y: centerY - 0.75, width: dash, height: 1.5 }
                  : { x: x + 1, y: y + 1, width: Math.max(width - 2, 1), height: height - 2, r: 2 },
              style,
              emphasis: { style },
            },
          ],
        };
      },
    },
  };
}
