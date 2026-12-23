import { render, screen, waitFor } from '@testing-library/react';
import { getInstanceByDom } from 'echarts/core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ActivitySeries, ChartPalette } from './DashboardPage';
import ActivityLineChart from './ActivityLineChart';
import { buildActivityOption, type ActivityInterval } from './activity-chart-option';

const palette: ChartPalette = {
  status: '#67c0ff',
  result: '#2bc4be',
  config: '#a78bfa',
  query: '#4ade80',
  error: '#ff4d4f',
};

const series: ActivitySeries = {
  status: [4, 5, 6, 1234],
  result: [1, 2, 3, 4],
  config: [2, 2, 2, 2],
  query: [0, 1, 0, 1],
  statusError: [0, 2, 0, 5],
  total: [7, 10, 11, 14],
};

const NOW = new Date(2026, 2, 14, 12, 0).getTime();
const HOUR = 60 * 60 * 1000;

interface BuiltSeries {
  id: string;
  lineStyle: { color: string };
  data: Array<[number, number]>;
}

function build(overrides: Partial<Parameters<typeof buildActivityOption>[0]> = {}) {
  const option = buildActivityOption({
    series,
    interval: '24h',
    palette,
    now: NOW,
    animate: true,
    ...overrides,
  });
  return { option, lines: option.series as unknown as BuiltSeries[] };
}

function tooltipFor(
  dataIndex: number,
  overrides: Partial<Parameters<typeof buildActivityOption>[0]> = {},
): HTMLElement {
  const { option } = build(overrides);
  const { formatter } = option.tooltip as {
    formatter: (params: Array<{ dataIndex: number }>) => HTMLElement;
  };
  return formatter([{ dataIndex }]);
}

describe('buildActivityOption', () => {
  it('maps every category, including reported errors, to a colored line', () => {
    const { lines } = build();

    expect(lines.map((line) => [line.id, line.lineStyle.color])).toEqual(
      Object.entries(palette),
    );
    expect(lines.find((line) => line.id === 'error')?.data.map(([, value]) => value))
      .toEqual([0, 2, 0, 5]);
  });

  it.each<[ActivityInterval, number]>([
    ['12h', 12],
    ['24h', 24],
    ['7d', 7 * 24],
  ])('spreads %s of points evenly up to now', (interval, hours) => {
    const times = build({ interval }).lines[0].data.map(([time]) => time);

    expect(times[0]).toBe(NOW - hours * HOUR);
    expect(times.at(-1)).toBe(NOW);
    expect(times[1] - times[0]).toBe((hours * HOUR) / 3);
  });

  it('pads shorter series with zeros and tolerates empty ones', () => {
    const { lines } = build({ series: { ...series, statusError: [3] } });
    expect(lines.find((line) => line.id === 'error')?.data.map(([, value]) => value))
      .toEqual([3, 0, 0, 0]);

    const empty = { status: [], result: [], config: [], query: [], statusError: [], total: [] };
    expect(build({ series: empty }).lines.every((line) => line.data.length === 0)).toBe(true);
  });

  it('draws dashed guides without the top and bottom edges', () => {
    expect(build().option.yAxis).toMatchObject({
      splitLine: { showMinLine: false, showMaxLine: false, lineStyle: { type: [4, 5] } },
    });
  });

  it('lists each category with a localized value in the tooltip', () => {
    const tooltip = tooltipFor(3);

    expect(tooltip).toHaveTextContent('12:00 PM');
    expect(tooltip).toHaveTextContent('Status logs1,234');
    expect(tooltip).toHaveTextContent('Reported errors5');
    expect(tooltipFor(3, { interval: '7d' })).toHaveTextContent('Sat, Mar 14');
  });

  it('does not turn a tampered palette color into markup', () => {
    const tooltip = tooltipFor(0, {
      palette: { ...palette, error: '"><img src=x onerror=alert(1)>' },
    });

    expect(tooltip.querySelector('img')).toBeNull();
  });
});

describe('ActivityLineChart', () => {
  beforeEach(() => {
    vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(600);
    vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(200);
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('draws the lines and recolors them when the palette changes', async () => {
    const { container, rerender, unmount } = render(
      <ActivityLineChart series={series} intervalLabel="24h" palette={palette} />,
    );

    expect(screen.getByRole('img', { name: /including reported errors/i })).toBeInTheDocument();
    for (const color of Object.values(palette)) {
      expect(container.querySelector(`path[stroke="${color}"]`)).not.toBeNull();
    }

    rerender(
      <ActivityLineChart
        series={series}
        intervalLabel="7d"
        palette={{ ...palette, error: '#123456' }}
      />,
    );
    expect(screen.getByText('7 days ago')).toBeInTheDocument();
    await waitFor(() => {
      expect(container.querySelector('path[stroke="#123456"]')).not.toBeNull();
    });
    expect(container.querySelector(`path[stroke="${palette.error}"]`)).toBeNull();

    expect(() => unmount()).not.toThrow();
  });

  it('keeps the hover markers when the dashboard refreshes, until the pointer leaves', async () => {
    const { container, rerender } = render(
      <ActivityLineChart series={series} intervalLabel="24h" palette={palette} />,
    );
    const chart = getInstanceByDom(container.querySelector<HTMLElement>('figure > div')!)!;
    const markers = () => container.querySelectorAll('path[fill="var(--bg-1)"]').length;
    const refresh = () => rerender(
      <ActivityLineChart series={{ ...series }} intervalLabel="24h" palette={palette} />,
    );

    chart.dispatchAction({ type: 'showTip', seriesIndex: 0, dataIndex: 2 });
    await waitFor(() => expect(markers()).toBe(5));
    refresh();
    chart.getZr().flush();
    expect(markers()).toBe(5);

    chart.dispatchAction({ type: 'updateAxisPointer', currTrigger: 'leave' });
    await waitFor(() => expect(markers()).toBe(0));
    refresh();
    chart.getZr().flush();
    expect(markers()).toBe(0);
  });
});
