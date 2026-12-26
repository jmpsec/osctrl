import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { getInstanceByDom, type EChartsType } from 'echarts/core';
import { beforeAll, describe, expect, it } from 'vitest';
import { i18n } from '$/i18n/i18n';
import type { EnvStats, PlatformCounts } from '$/api/stats';
import FleetCompositionChart from './FleetCompositionChart';
import {
  buildFleetOption,
  platformTotals,
  toFleetEnvironments,
  type FleetNode,
} from './fleet-composition-option';

// 'cimode' makes t() return its key, so these tests do not depend on wording.
beforeAll(async () => {
  await i18n.changeLanguage('cimode');
});

function env(name: string, counts: Partial<PlatformCounts>, total?: number): EnvStats {
  const platformCounts = { linux: 0, darwin: 0, windows: 0, other: 0, ...counts };
  return {
    uuid: `uuid-${name}`,
    name,
    total: total ?? Object.values(platformCounts).reduce((sum, count) => sum + count, 0),
    active: 0,
    inactive: 0,
    inactive_hours: 72,
    active_queries: 0,
    active_carves: 0,
    platform_counts: platformCounts,
  };
}

const corp = env('corp', { darwin: 5, windows: 3 });
const prod = env('prod', { linux: 30, windows: 2 });
const empty = env('empty', {});

function build(environments: EnvStats[], focusedName?: string) {
  const fleet = toFleetEnvironments(environments);
  const option = buildFleetOption({
    environments: fleet,
    focused: fleet.find(({ name }) => name === focusedName) ?? null,
    platformLabel: (platform) => platform,
    describe: (count, share) => `${count} at ${share}`,
    interactive: true,
    animate: false,
  });
  const [series] = option.series as unknown as Array<{
    data: Array<FleetNode & { name: string; children?: FleetNode[] }>;
    levels: unknown[];
  }>;
  return { option, series };
}

describe('toFleetEnvironments', () => {
  it('orders environments by size and drops empty platforms', () => {
    const fleet = toFleetEnvironments([corp, empty, prod]);

    expect(fleet.map(({ name, total }) => [name, total])).toEqual([
      ['prod', 32],
      ['corp', 8],
      ['empty', 0],
    ]);
    expect(fleet[0].platforms).toEqual([
      { key: 'linux', count: 30 },
      { key: 'windows', count: 2 },
    ]);
  });

  it('keeps nodes whose platform the API could not count', () => {
    const [failed] = toFleetEnvironments([env('failed', {}, 12)]);

    expect(failed.platforms).toEqual([{ key: 'unknown', count: 12 }]);
  });

  it('never shows fewer nodes than its platforms add up to', () => {
    expect(toFleetEnvironments([env('racing', { linux: 4 }, 3)])[0]).toMatchObject({
      total: 4,
      platforms: [{ key: 'linux', count: 4 }],
    });
  });

  it('sums platforms across environments in a fixed order', () => {
    expect(platformTotals(toFleetEnvironments([corp, prod]))).toEqual([
      { key: 'linux', count: 30 },
      { key: 'darwin', count: 5 },
      { key: 'windows', count: 5 },
    ]);
  });
});

describe('buildFleetOption', () => {
  it('nests platforms in environments and leaves out empty environments', () => {
    const { series } = build([corp, prod, empty]);

    expect(series.data.map(({ name, value }) => [name, value])).toEqual([
      ['prod', 32],
      ['corp', 8],
    ]);
    expect(series.data[1].children?.map(({ value }) => value)).toEqual([5, 3]);
  });

  it('shows only the platforms of a focused environment', () => {
    const { series } = build([corp, prod], 'corp');

    expect(series.data.map(({ name, value }) => [name, value])).toEqual([
      ['darwin', 5],
      ['windows', 3],
    ]);
    expect(series.levels).toHaveLength(2);
  });

  it('keeps environment names as text in tooltips', () => {
    const { option, series } = build([env('<img src=x onerror=alert(1)>', { linux: 4 })]);
    const { formatter } = option.tooltip as {
      formatter: (params: { data: unknown }) => HTMLElement;
    };
    const tooltip = formatter({ data: series.data[0] });

    expect(tooltip.querySelector('img')).toBeNull();
    expect(tooltip).toHaveTextContent('<img src=x onerror=alert(1)>');
    expect(tooltip).toHaveTextContent('4 at 1');
  });
});

describe('FleetCompositionChart', () => {
  const chart = () =>
    getInstanceByDom(screen.getByRole('img').firstElementChild as HTMLElement) as EChartsType;
  const arcNames = () => {
    const [series] = chart().getOption().series as Array<{ data: Array<{ name: string }> }>;
    return series.data.map(({ name }) => name);
  };
  /** Sends the event ECharts emits for an arc, which jsdom cannot hit-test. */
  const clickArc = (data: Partial<FleetNode>) =>
    act(() => {
      (chart() as unknown as { trigger: (name: string, event: object) => void }).trigger('click', {
        data,
      });
    });

  it('drills in and back out by clicking arcs', () => {
    render(<FleetCompositionChart environments={[corp, prod]} />);
    expect(arcNames()).toEqual(['prod', 'corp']);

    clickArc({ envUuid: 'uuid-corp' });
    expect(arcNames()).toHaveLength(2);
    expect(arcNames()).not.toContain('corp');
    expect(screen.getByRole('button', { name: /corp/, pressed: true })).toBeInTheDocument();

    clickArc({ envUuid: 'uuid-corp' });
    expect(arcNames()).toEqual(['prod', 'corp']);
  });

  it('drills in and back out with buttons, without losing focus', () => {
    render(<FleetCompositionChart environments={[corp, prod]} />);

    fireEvent.click(screen.getByRole('button', { name: /prod/ }));
    expect(arcNames()).not.toContain('prod');
    fireEvent.click(screen.getByRole('button', { name: 'charts.fleet.back' }));

    expect(arcNames()).toEqual(['prod', 'corp']);
    expect(document.activeElement).toBe(screen.getAllByRole('button')[0]);
  });

  it('returns to the fleet when the selected environment disappears', () => {
    const third = env('third', { other: 1 });
    const { rerender } = render(<FleetCompositionChart environments={[corp, prod, third]} />);
    fireEvent.click(screen.getByRole('button', { name: /corp/ }));

    rerender(<FleetCompositionChart environments={[prod, third]} />);

    expect(arcNames()).toEqual(['prod', 'third']);
  });

  it('goes straight to platforms when one environment has nodes', () => {
    render(<FleetCompositionChart environments={[prod, empty]} />);

    expect(arcNames()).toHaveLength(2);
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
    expect(screen.getByText('empty').parentElement).toHaveTextContent('0');
    clickArc({ envUuid: 'uuid-prod' });
    expect(arcNames()).toHaveLength(2);
  });

  it('does not offer to drill into an empty environment', () => {
    render(<FleetCompositionChart environments={[corp, prod, empty]} />);

    const lists = screen.getAllByRole('list');
    expect(within(lists.at(-1)!).getAllByRole('button')).toHaveLength(3);
    expect(screen.queryByRole('button', { name: /empty/ })).not.toBeInTheDocument();
  });

  it('has loading, error and empty states', () => {
    const { rerender } = render(<FleetCompositionChart environments={undefined} />);
    expect(screen.getByRole('status')).toBeInTheDocument();
    rerender(<FleetCompositionChart environments={undefined} isError />);
    expect(screen.getByRole('alert')).toBeInTheDocument();
    rerender(<FleetCompositionChart environments={[empty]} />);
    expect(screen.getByText('charts.fleet.empty')).toBeInTheDocument();
    expect(screen.queryByRole('img')).not.toBeInTheDocument();
  });
});
