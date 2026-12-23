import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { getInstanceByDom } from 'echarts/core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { i18n, setLanguageEphemeral } from '$/i18n/i18n';
import { ar } from '$/i18n/locales/ar/common';
import type { ActivitySeries, ChartPalette } from './DashboardPage';
import ActivityLineChart from './ActivityLineChart';
import {
  buildActivityOption,
  clampZoom,
  groupEvents,
  timeTicks,
  zoomBetween,
  type ActivityInterval,
} from './activity-chart-option';
import {
  activityWindow,
  hourOf,
  type ActivityEvent,
  type ActivityEvents,
} from './activity-events';

const palette: ChartPalette = {
  status: '#67c0ff',
  result: '#2bc4be',
  config: '#a78bfa',
  query: '#4ade80',
  error: '#ff4d4f',
};

const NOW = new Date(2026, 2, 14, 12, 0).getTime();
const HOUR = 60 * 60 * 1000;

const series: ActivitySeries = {
  start: NOW - 3 * HOUR,
  bucketMs: HOUR,
  status: [4, 5, 6, 1234],
  result: [1, 2, 3, 4],
  config: [2, 2, 2, 2],
  query: [0, 1, 0, 1],
  statusError: [0, 2, 0, 5],
  total: [7, 10, 11, 14],
};

const t = i18n.t;

function makeEvent(id: number, time: number, overrides: Partial<ActivityEvent> = {}): ActivityEvent {
  return { id, kind: 'query', time, username: 'alice', detail: `SELECT ${id};`, ...overrides };
}

interface BuiltSeries {
  id: string;
  type: string;
  stack?: string;
  itemStyle: { color: string; opacity: number };
  lineStyle: { color: string; opacity: number };
  symbolSize: (value: number[]) => number;
  data: Array<[number, number, number?]>;
}

function build(overrides: Partial<Parameters<typeof buildActivityOption>[0]> = {}) {
  const option = buildActivityOption({
    series,
    interval: '24h',
    palette,
    now: NOW,
    animate: true,
    t,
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
  it('stacks every category but errors, which the status logs already count', () => {
    const { lines } = build();
    const stacked = lines.filter(({ stack }) => stack === 'activity');

    expect(stacked.map((line) => [line.id, line.lineStyle.color])).toEqual(
      Object.entries(palette).filter(([key]) => key !== 'error'),
    );
    expect(lines.filter((line) => !stacked.includes(line)).map(({ id }) => id)).toEqual(['error']);
  });

  it('puts a dot on the baseline for each hour that reported errors', () => {
    const errors = build().lines.find(({ id }) => id === 'error')!;

    expect(errors).toMatchObject({ type: 'scatter', itemStyle: { color: palette.error } });
    expect(errors.data.map(([, y]) => y)).toEqual([0, 0, 0, 0]);
    expect(errors.data.map(([, , count]) => count)).toEqual([0, 2, 0, 5]);
    expect(errors.data.map((value) => errors.symbolSize(value as number[]) > 0))
      .toEqual([false, true, false, true]);
  });

  it('dims every category but the focused one', () => {
    const opacities = (focused: 'result' | 'error' | null) => (
      build({ focused }).lines.map(({ itemStyle }) => itemStyle.opacity === 1)
    );
    expect(opacities(null)).toEqual([true, true, true, true, true]);
    expect(opacities('result')).toEqual([false, true, false, false, false]);
    expect(opacities('error')).toEqual([false, false, false, false, true]);
  });

  it.each<[ActivityInterval, number]>([
    ['12h', 12],
    ['24h', 24],
    ['7d', 7 * 24],
  ])('covers %s up to the current hour, with each count on its own hour', (interval, hours) => {
    const { option, lines } = build({ interval, now: NOW + 25 * 60 * 1000 });

    expect(option.xAxis).toMatchObject({ min: NOW - (hours - 1) * HOUR, max: NOW });
    expect(lines[0].data.map(([time]) => time))
      .toEqual([NOW - 3 * HOUR, NOW - 2 * HOUR, NOW - HOUR, NOW]);
  });

  it('keeps counts on their hour when the data has gone stale', () => {
    const { option, lines } = build({ now: NOW + 6 * HOUR });

    expect(option.xAxis).toMatchObject({ max: NOW + 6 * HOUR });
    expect(lines[0].data.at(-1)).toEqual([NOW, 1234]);
    // Hours without a bucket are left out, and so are counts before the window.
    expect(lines.every((line) => line.data.length === 4)).toBe(true);
    expect(build({ now: NOW + 22 * HOUR }).lines[0].data.map(([time]) => time)).toEqual([NOW - HOUR, NOW]);
    // The tooltip follows the points, not the original indexes.
    expect(tooltipFor(1, { now: NOW + 22 * HOUR })).toHaveTextContent('Status logs1,234');
  });

  it('pads shorter series with zeros and tolerates empty ones', () => {
    const { lines } = build({ series: { ...series, statusError: [3] } });
    expect(lines.find((line) => line.id === 'error')?.data.map(([, , count]) => count))
      .toEqual([3, 0, 0, 0]);

    const empty = { start: NaN, bucketMs: HOUR, status: [], result: [], config: [], query: [], statusError: [], total: [] };
    expect(build({ series: empty }).lines.every((line) => line.data.length === 0)).toBe(true);
  });

  it('labels the scale with short localized counts', () => {
    const { axisLabel } = build().option.yAxis as { axisLabel: { formatter: (value: number) => string } };
    expect(axisLabel.formatter(12_500)).toBe('13K');
  });

  it('lists each category with a localized value in the tooltip', () => {
    const tooltip = tooltipFor(3);

    expect(tooltip).toHaveTextContent('12:00 PM');
    expect(tooltip).toHaveTextContent('Status logs1,234');
    expect(tooltip).toHaveTextContent('Reported errors5');
    expect(tooltipFor(3, { interval: '7d' })).toHaveTextContent('Sat, Mar 14');
  });

  it('applies a zoom, clears it, and never takes over the scroll wheel', () => {
    const zoom = { from: NOW - 2 * HOUR, to: NOW };
    expect(build({ zoom }).option.dataZoom).toMatchObject({
      disabled: true, startValue: zoom.from, endValue: zoom.to,
    });
    expect(build().option.dataZoom).toMatchObject({ disabled: true, start: 0, end: 100 });
  });

  it('draws one marker per hour with a count, and drops counts where they would collide', () => {
    const groups = groupEvents(
      [makeEvent(1, NOW - HOUR), makeEvent(2, NOW - HOUR + 5), makeEvent(3, NOW, { kind: 'carve' })],
      activityWindow('24h', NOW),
    );
    const markers = (interval: ActivityInterval) => (build({ groups, interval }).lines[0] as unknown as {
      markPoint: {
        data: Array<{ coord: number[]; symbol: string; label: { formatter: string } }>;
        label: { show: boolean };
      };
    }).markPoint;

    expect(markers('24h').data.map(({ coord, symbol }) => [coord, symbol]))
      .toEqual([[[NOW - HOUR, 0], 'circle'], [[NOW, 0], 'diamond']]);
    expect(markers('24h').data.map(({ label }) => label.formatter)).toEqual(['2', '']);
    expect(markers('24h').label.show).toBe(true);
    expect(markers('7d').label.show).toBe(false);
  });

  it('adds the events of the hovered hour to the tooltip as plain text', () => {
    const groups = groupEvents(
      Array.from({ length: 6 }, (_, id) => makeEvent(id, NOW, {
        username: '<b>eve</b>',
        detail: `<img src=x onerror=alert(1)>${'x'.repeat(500)}`,
      })),
      activityWindow('24h', NOW),
    );
    const tooltip = tooltipFor(3, { groups });

    expect(tooltip).toHaveTextContent('<b>eve</b>');
    expect(tooltip).toHaveTextContent('<img src=x onerror=alert(1)>');
    expect(tooltip.querySelector('img, b')).toBeNull();
    expect(tooltip.textContent!.length).toBeLessThan(1000);
    expect(tooltip).toHaveTextContent(t('charts.activity.moreEvents', { total: '2' }));
    expect(tooltipFor(2, { groups })).not.toHaveTextContent('eve');
  });

  it('does not turn a tampered palette color into markup', () => {
    const tooltip = tooltipFor(0, {
      palette: { ...palette, error: '"><img src=x onerror=alert(1)>' },
    });

    expect(tooltip.querySelector('img')).toBeNull();
  });
});

describe('timeTicks', () => {
  it.each<[ActivityInterval, string[]]>([
    ['12h', ['4:00 AM', '6:00 AM', '8:00 AM']],
    ['24h', ['6:00 PM', '12:00 AM', '6:00 AM']],
    ['7d', ['9 Mon', '10 Tue', '11 Wed', '12 Thu', '13 Fri']],
  ])('labels round local times across %s, clear of both ends', (interval, labels) => {
    expect(timeTicks(activityWindow(interval, NOW)).map(({ label }) => label)).toEqual(labels);
  });
});

describe('timeTicks beside dated captions', () => {
  it('leaves more room at both ends', () => {
    const range = activityWindow('24h', NOW);
    expect(timeTicks(range, true).map(({ label }) => label)).toEqual(['12:00 AM']);
  });
});

describe('groupEvents', () => {
  it('groups by hour in time order, marks mixed hours and leaves out other times', () => {
    const range = activityWindow('12h', NOW);
    const groups = groupEvents([
      makeEvent(1, NOW + 10, { kind: 'config' }),
      makeEvent(2, NOW - HOUR + 10),
      makeEvent(3, NOW - 10, { kind: 'carve' }),
      makeEvent(4, range.from - 1),
    ], range);

    expect(groups.map(({ time, kind, events }) => [time, kind, events.map(({ id }) => id)]))
      .toEqual([[NOW - HOUR, 'mixed', [2, 3]], [NOW, 'config', [1]]]);
  });
});

describe('zoomBetween', () => {
  const range = activityWindow('24h', NOW);

  it('covers the whole hours touched, in either direction', () => {
    const expected = { from: NOW - 5 * HOUR, to: NOW - 2 * HOUR };
    expect(zoomBetween(NOW - 4.5 * HOUR, NOW - 2.2 * HOUR, range)).toEqual(expected);
    expect(zoomBetween(NOW - 2.2 * HOUR, NOW - 4.5 * HOUR, range)).toEqual(expected);
  });

  it('keeps at least one hour and stays in the window', () => {
    expect(zoomBetween(NOW, NOW + 9, range)).toEqual({ from: NOW - HOUR, to: NOW });
    expect(zoomBetween(range.from - 9, range.from, range))
      .toEqual({ from: range.from, to: range.from + HOUR });
    expect(zoomBetween(range.from, NOW, range)).toBeNull();
  });

  it('trims a zoom as the window moves on, then drops it', () => {
    const zoom = { from: range.from, to: range.from + 3 * HOUR };
    const later = (hours: number) => clampZoom(zoom, activityWindow('24h', NOW + hours * HOUR));
    expect(later(1)).toEqual({ from: range.from + HOUR, to: range.from + 3 * HOUR });
    expect(later(3)).toBeNull();
  });
});

describe('ActivityLineChart', () => {
  // The component reads the clock, so its data has to end at the current hour.
  const recent = { ...series, start: Math.floor(Date.now() / HOUR) * HOUR - 3 * HOUR };

  beforeEach(() => {
    vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(600);
    vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(200);
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('draws the activity and recolors it when the palette changes', async () => {
    const { container, rerender, unmount } = render(
      <ActivityLineChart series={recent} intervalLabel="24h" palette={palette} />,
    );

    expect(screen.getByRole('img', { name: /including reported errors/i })).toBeInTheDocument();
    for (const color of Object.values(palette)) {
      expect(container.querySelector(`path[stroke="${color}"], path[fill="${color}"]`)).not.toBeNull();
    }

    rerender(
      <ActivityLineChart
        series={recent}
        intervalLabel="7d"
        palette={{ ...palette, error: '#123456' }}
      />,
    );
    expect(screen.getByText('7 days ago')).toBeInTheDocument();
    await waitFor(() => {
      expect(container.querySelector('path[fill="#123456"]')).not.toBeNull();
    });
    expect(container.querySelector(`path[fill="${palette.error}"]`)).toBeNull();

    expect(() => unmount()).not.toThrow();
  });

  it('keeps the hover markers when the dashboard refreshes, until the pointer leaves', async () => {
    const { container, rerender } = render(
      <ActivityLineChart series={recent} intervalLabel="24h" palette={palette} />,
    );
    const chart = getInstanceByDom(container.querySelector<HTMLElement>('figure > div')!)!;
    const markers = () => container.querySelectorAll('path[fill="var(--bg-1)"]').length;
    const refresh = () => rerender(
      <ActivityLineChart series={{ ...recent }} intervalLabel="24h" palette={palette} />,
    );

    chart.dispatchAction({ type: 'showTip', seriesIndex: 0, dataIndex: 2 });
    await waitFor(() => expect(markers()).toBe(4));
    refresh();
    chart.getZr().flush();
    expect(markers()).toBe(4);

    chart.dispatchAction({ type: 'updateAxisPointer', currTrigger: 'leave' });
    await waitFor(() => expect(markers()).toBe(0));
    refresh();
    chart.getZr().flush();
    expect(markers()).toBe(0);
  });

  const hours = Array.from({ length: 24 }, (_, i) => i);
  const fullSeries: ActivitySeries = {
    start: hourOf(Date.now()) - 23 * HOUR, bucketMs: HOUR,
    status: hours, result: hours, config: hours, query: hours, statusError: hours, total: hours,
  };
  const resetName = () => t('charts.activity.resetZoom');
  const drag = (from: number, to: number, pointerType = 'mouse') => {
    const figure = screen.getByRole('img');
    // jsdom's PointerEvent support is partial, so set the fields directly.
    const pointer = (type: string, clientX: number) => Object.assign(
      new MouseEvent(type, { bubbles: true, cancelable: true, clientX, clientY: 100 }),
      { pointerType },
    );
    fireEvent(figure, pointer('pointerdown', from));
    fireEvent(window, pointer('pointermove', to));
    const selected = screen.queryByTestId('zoom-selection');
    fireEvent(window, pointer('pointerup', to));
    return selected;
  };
  const range = (container: HTMLElement) => {
    const chart = getInstanceByDom(container.querySelector<HTMLElement>('figure > div')!)!;
    const [zoom] = chart.getOption().dataZoom as Array<{ startValue: number; endValue: number }>;
    return (zoom.endValue - zoom.startValue) / HOUR;
  };

  it('zooms by dragging, survives a refresh, and resets from the button', () => {
    const chart = (next = fullSeries) => (
      <ActivityLineChart series={next} intervalLabel="24h" palette={palette} />
    );
    const { container, rerender } = render(chart());
    expect(screen.queryByRole('button', { name: resetName() })).toBeNull();

    expect(drag(150, 300)).not.toBeNull();
    const zoomed = range(container);
    expect(zoomed).toBeGreaterThanOrEqual(5);
    expect(zoomed).toBeLessThanOrEqual(8);
    expect(screen.queryByTestId('zoom-selection')).toBeNull();
    expect(screen.queryByText('24 hours ago')).toBeNull();

    rerender(chart({ ...fullSeries }));
    expect(range(container)).toBe(zoomed);

    fireEvent.click(screen.getByRole('button', { name: resetName() }));
    expect(range(container)).toBe(23);
    expect(screen.queryByRole('button', { name: resetName() })).toBeNull();
    expect(container.firstElementChild).toHaveFocus();
  });

  it('resets the zoom when the interval changes, and does not bring it back', () => {
    const chart = (interval: ActivityInterval) => (
      <ActivityLineChart series={fullSeries} intervalLabel={interval} palette={palette} />
    );
    const { container, rerender } = render(chart('24h'));
    drag(150, 300);
    rerender(chart('12h'));
    expect(screen.queryByRole('button', { name: resetName() })).toBeNull();
    expect(range(container)).toBe(11);
    rerender(chart('24h'));
    expect(range(container)).toBe(23);
  });

  it('ignores clicks, touch and the scroll wheel, and cancels with Escape', () => {
    const { container } = render(
      <ActivityLineChart series={fullSeries} intervalLabel="24h" palette={palette} />,
    );
    drag(150, 152);
    drag(150, 300, 'touch');
    const inner = container.querySelector('figure > div > div')!;
    const wheel = new WheelEvent('wheel', { bubbles: true, cancelable: true, deltaY: 100, clientX: 300, clientY: 100 });
    inner.dispatchEvent(wheel);
    expect(wheel.defaultPrevented).toBe(false);

    const figure = screen.getByRole('img');
    fireEvent(figure, new MouseEvent('pointerdown', { bubbles: true, clientX: 150, clientY: 100 }));
    fireEvent(window, new MouseEvent('pointermove', { clientX: 300 }));
    expect(screen.getByTestId('zoom-selection')).toBeInTheDocument();
    fireEvent.keyDown(window, { key: 'Escape' });
    fireEvent(window, new MouseEvent('pointerup', { clientX: 300 }));
    expect(range(container)).toBe(23);
  });

  describe('with events', () => {
    const now = Date.now();
    const loaded: ActivityEvents = {
      items: [
        makeEvent(1, now, { detail: '<i>SELECT</i>' }),
        makeEvent(2, hourOf(now) - 20 * HOUR, { kind: 'carve', detail: '/etc/passwd' }),
      ],
      status: 'ready',
      ownEntriesOnly: false,
      completeSince: null,
    };
    const chart = (events?: ActivityEvents, nextSeries = fullSeries) => (
      <ActivityLineChart series={nextSeries} intervalLabel="24h" palette={palette} events={events} />
    );
    const openList = (total: number) => {
      const summary = screen.getByText(t('charts.activity.eventList', { total: String(total) }));
      const details = summary.closest('details')!;
      details.open = true;
      fireEvent(details, new Event('toggle'));
      return within(details);
    };

    it('draws a marker per hour and removes markers that are gone', async () => {
      const { container, rerender } = render(chart(loaded));
      const markers = () => container.querySelectorAll('figure path[fill="var(--text-3)"]').length;
      const instance = getInstanceByDom(container.querySelector<HTMLElement>('figure > div')!)!;
      await waitFor(() => expect(markers()).toBeGreaterThanOrEqual(2));
      rerender(chart({ ...loaded, items: [] }));
      instance.getZr().flush();
      await waitFor(() => expect(markers()).toBe(0));
    });

    it('keeps each count on its own marker after zooming', async () => {
      const items = [
        ...Array.from({ length: 4 }, (_, id) => makeEvent(id, hourOf(now) - 20 * HOUR)),
        ...Array.from({ length: 7 }, (_, id) => makeEvent(id + 10, now)),
      ];
      const { container } = render(chart({ ...loaded, items }));
      const labels = () => [...container.querySelectorAll('figure text[fill="var(--text-2)"]')].map((node) => node.textContent);
      await waitFor(() => expect(labels()).toEqual(['4', '7']));
      drag(400, 595);
      await waitFor(() => expect(labels()).toEqual(['7']));
    });

    it('lists the same events as text, limited to the zoomed hours', () => {
      const { container } = render(chart(loaded));
      const items = openList(2).getAllByRole('listitem');
      expect(items.map((item) => item.textContent)).toEqual([
        expect.stringContaining('<i>SELECT</i>'),
        expect.stringContaining('/etc/passwd'),
      ]);
      expect(container.querySelector('li i')).toBeNull();

      drag(45, 200);
      expect(openList(1).getByText('/etc/passwd')).toBeInTheDocument();
    });

    it('renders long lists in steps', () => {
      const many = Array.from({ length: 150 }, (_, id) => makeEvent(id, now));
      render(chart({ ...loaded, items: many }));
      const list = openList(150);
      expect(list.getAllByRole('listitem')).toHaveLength(100);
      fireEvent.click(list.getByRole('button'));
      expect(list.getAllByRole('listitem')).toHaveLength(150);
    });

    it.each<[string, Partial<ActivityEvents>]>([
      ['eventsLoading', { items: [], status: 'loading' }],
      ['eventsError', { items: [], status: 'error' }],
      ['eventsEmpty', { items: [] }],
      ['ownEntriesOnly', { ownEntriesOnly: true }],
    ])('explains %s and still draws the activity', (key, overrides) => {
      const { container } = render(chart({ ...loaded, ...overrides }));
      expect(screen.getByText(t(`charts.activity.${key}`))).toBeInTheDocument();
      expect(container.querySelector(`path[stroke="${palette.status}"]`)).not.toBeNull();
    });

    it('says when older events were not loaded', () => {
      render(chart({ ...loaded, completeSince: now - HOUR }));
      const time = new Intl.DateTimeFormat('en-US', { dateStyle: 'medium', timeStyle: 'short' })
        .format(now - HOUR);
      expect(screen.getByText(t('charts.activity.eventsIncomplete', { time }))).toBeInTheDocument();
    });

    it('shows no event text without the events prop', () => {
      render(chart());
      expect(screen.queryByText(t('charts.activity.eventsEmpty'))).toBeNull();
    });
  });

  it.each(['loading', 'ready', 'error'] as const)('explains an empty chart when %s', (status) => {
    const empty = { start: NaN, bucketMs: HOUR, status: [], result: [], config: [], query: [], statusError: [], total: [] };
    render(<ActivityLineChart series={empty} intervalLabel="24h" palette={palette} status={status} />);
    expect(screen.getByText(t(`charts.activity.empty.${status}`))).toBeInTheDocument();
  });

  it('translates the chart, its table and its counts', async () => {
    await setLanguageEphemeral('ar');
    try {
      const events = {
        status: 'ready' as const, ownEntriesOnly: false, completeSince: null,
        items: [makeEvent(1, Date.now(), { detail: '/tmp/update-agent' }), makeEvent(2, Date.now())],
      };
      const { container } = render(
        <ActivityLineChart series={fullSeries} intervalLabel="24h" palette={palette} events={events} />,
      );
      expect(screen.getByRole('img')).toHaveAccessibleName(ar.charts.activity.label);
      expect(container.querySelector('figcaption')).toHaveTextContent(
        new RegExp(`^${ar.charts.activity.ago['24h']}.*${ar.charts.activity.now}$`),
      );
      await waitFor(() => expect(container.querySelector('figure text[fill="var(--text-2)"]')).toHaveTextContent('٢'));
      for (const details of container.querySelectorAll('details')) {
        details.open = true;
        fireEvent(details, new Event('toggle'));
      }
      expect(screen.getByRole('columnheader', { name: ar.charts.activity.category.error })).toBeInTheDocument();
      // Paths and SQL keep their order in a right-to-left page.
      expect(screen.getByText('/tmp/update-agent')).toHaveAttribute('dir', 'ltr');
    } finally {
      await setLanguageEphemeral('en');
    }
  });

  it('offers the hourly counts as a table', () => {
    render(<ActivityLineChart series={recent} intervalLabel="24h" palette={palette} />);
    const details = screen.getByText(t('charts.activity.dataTable')).closest('details')!;
    details.open = true;
    fireEvent(details, new Event('toggle'));
    expect(screen.getAllByRole('row')).toHaveLength(5);
    expect(screen.getByRole('cell', { name: '1,234' })).toBeInTheDocument();
  });
});
