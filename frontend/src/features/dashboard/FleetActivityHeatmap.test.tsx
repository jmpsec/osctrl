import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  Outlet,
  RouterProvider,
} from '@tanstack/react-router';
import { getInstanceByDom } from 'echarts/core';
import { ApiError } from '$/api/client';
import type { ListNodesParams } from '$/api/nodes';
import type { NodeTileSeries } from '$/api/stats';
import type { NodesPagedResponse, OsqueryNode } from '$/api/types';
import { FleetActivityHeatmap } from './FleetActivityHeatmap';
import {
  ACTIVITY_COLORS,
  activityStep,
  buildFleetHeatmap,
  HOUR_MS,
  type FleetHeatmapData,
} from './fleet-heatmap-data';
import { buildFleetHeatmapOption, type FleetHeatmapText } from './fleet-heatmap-option';

const mockListNodes = vi.fn<(params: ListNodesParams) => Promise<NodesPagedResponse>>();
const mockTiles =
  vi.fn<(env: string, uuids: string[], days?: number) => Promise<Record<string, NodeTileSeries>>>();

vi.mock('$/api/nodes', () => ({
  listNodes: (params: ListNodesParams) => mockListNodes(params),
}));
vi.mock('$/api/stats', () => ({
  getNodeActivityTilesBatch: (env: string, uuids: string[], days?: number) =>
    mockTiles(env, uuids, days),
}));

const node = (uuid: string, hostname = `host-${uuid}`) =>
  ({ uuid, hostname, localname: '' }) as OsqueryNode;

/** Two UTC days of hourly totals, as the server returns them for `now`. */
function tiles(now: number, eventsByHoursAgo: Record<number, number>): NodeTileSeries {
  const start = Math.floor(now / (24 * HOUR_MS)) * 24 * HOUR_MS - 24 * HOUR_MS;
  const total = new Array<number>(48).fill(0);
  for (const [hoursAgo, events] of Object.entries(eventsByHoursAgo)) {
    total[Math.floor((now - start) / HOUR_MS) - Number(hoursAgo)] = events;
  }
  return { start: new Date(start).toISOString(), bucket_seconds: 3600, total } as NodeTileSeries;
}

const NOW = Date.UTC(2026, 2, 14, 1, 20);

describe('buildFleetHeatmap', () => {
  it('takes the trailing 24 hours across UTC midnight, without future hours', () => {
    const { hourStarts, rows } = buildFleetHeatmap({
      nodes: [node('A')],
      tiles: { A: tiles(NOW, { 0: 5, 23: 7, 24: 99, '-1': 88 }) },
      totalNodes: 1,
      now: NOW,
    });

    expect(hourStarts).toHaveLength(24);
    expect(hourStarts.at(-1)).toBe(Date.UTC(2026, 2, 14, 1));
    expect(rows[0].hours[0]).toBe(7);
    expect(rows[0].hours.at(-1)).toBe(5);
    expect(rows[0]).toMatchObject({ total: 12, silentHours: 22 });
  });

  it('puts the busiest first and keeps missing data apart from silence', () => {
    const { rows } = buildFleetHeatmap({
      nodes: [node('MISSING'), node('SILENT'), node('quiet'), node('BUSY')],
      // The server keys its response by upper-case UUID.
      tiles: { SILENT: tiles(NOW, {}), QUIET: tiles(NOW, { 1: 1 }), BUSY: tiles(NOW, { 1: 9 }) },
      totalNodes: 4,
      now: NOW,
    });

    expect(rows.map((row) => [row.uuid, row.total, row.silentHours])).toEqual([
      ['BUSY', 9, 23],
      ['quiet', 1, 23],
      ['SILENT', 0, 24],
      ['MISSING', null, 0],
    ]);
    expect(rows[3].hours.every((value) => value === null)).toBe(true);
  });

  it('reports hours outside the series, or not hourly, as missing', () => {
    const build = (series: NodeTileSeries, now: number) =>
      buildFleetHeatmap({ nodes: [node('A')], tiles: { A: series }, totalNodes: 1, now }).rows[0];

    const later = build(tiles(NOW, {}), NOW + 24 * HOUR_MS);
    expect(later.hours.at(-1)).toBeNull();
    expect(later.hours[0]).toBe(0);
    expect(build({ ...tiles(NOW, {}), bucket_seconds: 60 }, NOW).total).toBeNull();
    expect(build({ ...tiles(NOW, {}), start: 'nonsense' }, NOW).total).toBeNull();
  });

  it('reports hours before enrollment as missing, unless something was counted', () => {
    const enrolled = { ...node('A'), created_at: new Date(NOW - HOUR_MS).toISOString() };
    const { rows } = buildFleetHeatmap({
      nodes: [enrolled], tiles: { A: tiles(NOW, { 0: 5, 10: 3 }) }, totalNodes: 1, now: NOW,
    });

    expect(rows[0].hours.slice(-3)).toEqual([null, 0, 5]);
    expect(rows[0].hours.at(-11)).toBe(3);
    expect(rows[0]).toMatchObject({ total: 8, silentHours: 1 });
  });

  it('assigns buckets that start mid-hour to the hour they start in', () => {
    const series = { ...tiles(NOW, { 0: 5 }), start: new Date(NOW - 25 * HOUR_MS).toISOString() };
    const { rows } = buildFleetHeatmap({ nodes: [node('A')], tiles: { A: series }, totalNodes: 1, now: NOW });
    expect(rows[0].hours.at(-1)).toBe(5);
  });

  it('names a node by hostname, then local name, then UUID', () => {
    const nodes = [node('A', 'web'), { ...node('B', ''), localname: 'mac' }, node('C', '')];
    const { rows } = buildFleetHeatmap({ nodes, tiles: {}, totalNodes: 3, now: NOW });
    expect(rows.map((row) => row.name)).toEqual(['web', 'mac', 'C']);
  });
});

describe('activityStep', () => {
  it.each([
    [null, null],
    [0, null],
    [1, 0],
    [9, 0],
    [10, 1],
    [299, 3],
    [1000, 5],
    [65_535, 5],
  ])('maps %s to step %s', (value, step) => {
    expect(activityStep(value)).toBe(step);
  });
});

const text: FleetHeatmapText = {
  events: 'Events',
  silent: 'Silent',
  noData: 'No data',
  hourInProgress: 'So far',
  formatHour: (start) => `h${(start - Date.UTC(2026, 2, 13, 2)) / HOUR_MS}`,
  formatCount: String,
};

const HOSTILE = '<img src=x onerror=alert(1)>';

function twoRows(): FleetHeatmapData {
  return buildFleetHeatmap({
    nodes: [node('A', HOSTILE), node('B')],
    tiles: { A: tiles(NOW, { 0: 45, 23: 3 }) },
    totalNodes: 2,
    now: NOW,
  });
}

describe('buildFleetHeatmapOption', () => {
  interface Shape {
    shape: { width: number; height: number };
    style: { fill: string };
  }
  function draw(dataIndex: number): Shape[] {
    const series = buildFleetHeatmapOption(twoRows(), text).series as unknown as {
      data: Array<[number, number]>;
      renderItem: (params: unknown, api: unknown) => { children: Shape[] };
    };
    return series.renderItem(
      { dataIndex },
      {
        value: (dimension: number) => series.data[dataIndex][dimension],
        coord: ([x, y]: number[]) => [x * 30 + 15, y * 24 + 12],
        size: () => [30, 24],
      },
    ).children;
  }

  it('fills active hours, dashes silent ones and leaves missing ones blank', () => {
    const [target, low] = draw(0);
    expect(target).toMatchObject({ shape: { x: 0, y: 0, width: 30, height: 24 } });
    expect(low).toMatchObject({ shape: { width: 28, height: 22 }, style: { fill: ACTIVITY_COLORS[0] } });
    expect(draw(23)[1].style.fill).toBe(ACTIVITY_COLORS[2]);

    const silent = draw(1)[1];
    expect(silent.shape).toMatchObject({ width: 8, height: 1.5 });
    expect(ACTIVITY_COLORS).not.toContain(silent.style.fill);

    expect(draw(24)).toHaveLength(1);
  });

  it('describes a cell in the tooltip without interpreting the host name', () => {
    const { formatter } = buildFleetHeatmapOption(twoRows(), text).tooltip as {
      formatter: (params: { dataIndex: number }) => HTMLElement;
    };

    const active = formatter({ dataIndex: 23 });
    expect(active.querySelector('img')).toBeNull();
    expect(active.textContent).toBe(`${HOSTILE}h23So farEvents45`);
    expect(formatter({ dataIndex: 1 }).textContent).toBe(`${HOSTILE}h1Silent`);
    expect(formatter({ dataIndex: 24 }).textContent).toBe('host-Bh0No data');
    expect(formatter({ dataIndex: 999 }).textContent).toBe('');
  });
});

function page(nodes: OsqueryNode[], total = nodes.length): NodesPagedResponse {
  return { items: nodes, page: 1, page_size: 50, total_items: total, total_pages: 1 };
}

function renderPanel() {
  const client = new QueryClient({ defaultOptions: { queries: { retryDelay: 0 } } });
  const root = createRootRoute({ component: Outlet });
  const app = createRoute({ getParentRoute: () => root, path: '/_app', component: Outlet });
  const router = createRouter({
    routeTree: root.addChildren([
      app.addChildren([
        createRoute({
          getParentRoute: () => app,
          path: '/',
          component: () => <FleetActivityHeatmap env="env-1" />,
        }),
        createRoute({
          getParentRoute: () => app,
          path: '/env/$env/nodes/$uuid',
          component: () => <p>node page</p>,
        }),
      ]),
    ]),
    history: createMemoryHistory({ initialEntries: ['/_app'] }),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router as never} />
    </QueryClientProvider>,
  );
  return { client, router };
}

describe('FleetActivityHeatmap', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockListNodes.mockResolvedValue(page([node('A'), node('B')], 1234));
    mockTiles.mockResolvedValue({ A: tiles(Date.now(), { 0: 5 }), B: tiles(Date.now(), { 1: 70_000 }) });
  });

  it('asks for the 50 most recently seen nodes and two days of tiles, once', async () => {
    const { client } = renderPanel();
    expect(await screen.findByRole('status')).toBeInTheDocument();
    await screen.findAllByRole('listitem');

    expect(mockListNodes).toHaveBeenCalledExactlyOnceWith({
      env: 'env-1', sort: 'lastseen', dir: 'desc', page: 1, pageSize: 50,
    });
    expect(mockTiles).toHaveBeenCalledExactlyOnceWith('env-1', ['A', 'B'], 2);

    // Fleet events invalidate these every few seconds.
    await client.invalidateQueries({ queryKey: ['nodes'] });
    await client.invalidateQueries({ queryKey: ['node-tiles-batch'] });
    expect(mockListNodes).toHaveBeenCalledTimes(1);
  });

  it('never requests tiles for more than 50 nodes', async () => {
    mockListNodes.mockResolvedValue(page(Array.from({ length: 80 }, (_, i) => node(`N${i}`))));
    renderPanel();
    await waitFor(() => expect(mockTiles).toHaveBeenCalled());
    expect(mockTiles.mock.calls[0][1]).toHaveLength(50);
  });

  it('links every row to its node, busiest first, in line with the chart', async () => {
    const { router } = renderPanel();
    const links = await screen.findAllByRole('link');
    expect(links.map((link) => link.textContent)).toEqual(['host-B', 'host-A']);
    expect(await screen.findByRole('img')).toHaveStyle({ height: '48px' });

    expect(screen.getByText(/routine check-ins/)).toBeInTheDocument();
    links[0].focus();
    await userEvent.keyboard('{Enter}');
    await waitFor(() => expect(router.state.location.pathname).toBe('/_app/env/env-1/nodes/B'));
  });

  it('opens a node when any cell of its row is clicked', async () => {
    const { router } = renderPanel();
    const figure = await screen.findByRole('img');
    const chart = getInstanceByDom(figure.firstElementChild as HTMLElement)!;
    (chart as unknown as { trigger: (name: string, event: unknown) => void })
      .trigger('click', { dataIndex: 24 });
    await waitFor(() => expect(router.state.location.pathname).toBe('/_app/env/env-1/nodes/A'));
  });

  it('offers every value as a table', async () => {
    renderPanel();
    await screen.findAllByRole('listitem');
    await userEvent.click(screen.getByRole('button'));

    const rows = within(screen.getByRole('table')).getAllByRole('row');
    expect(rows).toHaveLength(3);
    const cells = within(rows[1]).getAllByRole('cell').map((cell) => cell.textContent);
    expect(cells).toHaveLength(25);
    expect(cells[0]).toBe('70,000+');
    expect(cells.at(-1)).toBe('0');
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
  });

  it('shows an empty state without requesting tiles for anyone', async () => {
    mockListNodes.mockResolvedValue(page([]));
    mockTiles.mockResolvedValue({});
    renderPanel();
    expect(await screen.findByText(/fleetHeatmap\.empty$|No nodes/)).toBeInTheDocument();
    expect(mockTiles).toHaveBeenCalledWith('env-1', [], 2);
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('reports a failure and recovers on retry', async () => {
    mockTiles.mockRejectedValueOnce(new Error('boom')).mockRejectedValueOnce(new Error('boom'));
    renderPanel();
    const alert = await screen.findByRole('alert');
    await userEvent.click(within(alert).getByRole('button'));
    expect(await screen.findAllByRole('listitem')).toHaveLength(2);
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('tells a missing activity store apart from other failures', async () => {
    mockTiles.mockRejectedValue(new ApiError('activity store not configured', 503));
    renderPanel();
    expect(await screen.findByText(/unavailable$|not available/)).toBeInTheDocument();
  });

  it('keeps the last data on screen when a refresh fails', async () => {
    const { client } = renderPanel();
    await screen.findAllByRole('listitem');
    mockListNodes.mockRejectedValue(new Error('boom'));
    await client.refetchQueries({ queryKey: ['fleet-activity-heatmap'] });
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.getAllByRole('listitem')).toHaveLength(2);
  });
});
