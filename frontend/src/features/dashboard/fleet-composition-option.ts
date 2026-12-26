import type { SunburstSeriesOption } from 'echarts/charts';
import type { TooltipComponentOption } from 'echarts/components';
import type { ComposeOption } from 'echarts/core';
import type { EnvStats, PlatformCounts } from '$/api/stats';
import { element, TOOLTIP_PANEL } from '$/components/charts/chart-utils';

export type FleetChartOption = ComposeOption<SunburstSeriesOption | TooltipComponentOption>;

/**
 * 'unknown' holds nodes the API counted without a platform: /stats reports zero
 * platform counts for an environment when that lookup fails.
 */
export type FleetPlatform = keyof PlatformCounts | 'unknown';

export interface FleetEnvironment {
  uuid: string;
  name: string;
  total: number;
  platforms: Array<{ key: FleetPlatform; count: number }>;
}

export const FLEET_PLATFORMS: FleetPlatform[] = ['linux', 'darwin', 'windows', 'other', 'unknown'];

/** macOS is teal because --info, its color elsewhere, is also the Windows color. */
export const FLEET_PLATFORM_COLOR: Record<FleetPlatform, string> = {
  linux: 'var(--plat-linux, var(--warning))',
  darwin: 'var(--plat-mac, var(--nav-teal))',
  windows: 'var(--plat-windows, var(--info))',
  other: 'var(--text-3)',
  unknown: 'var(--border-strong)',
};

const ENVIRONMENT_COLOR = 'var(--border-strong)';
/** Shares of the full circle below which an arc cannot hold its label. */
const MIN_ENVIRONMENT_LABEL_SHARE = 0.2;
const MIN_PLATFORM_LABEL_SHARE = 0.08;

const safeCount = (value: number | undefined) =>
  Number.isFinite(value) && value! > 0 ? value! : 0;

/** Environments by size, largest first, each with its non-empty platforms. */
export function toFleetEnvironments(environments: EnvStats[]): FleetEnvironment[] {
  return environments
    .map((env) => {
      const known = FLEET_PLATFORMS.filter((key) => key !== 'unknown').map((key) => ({
        key,
        count: safeCount(env.platform_counts?.[key as keyof PlatformCounts]),
      }));
      const knownTotal = known.reduce((sum, { count }) => sum + count, 0);
      const total = Math.max(safeCount(env.total), knownTotal);
      return {
        uuid: env.uuid,
        name: env.name,
        total,
        platforms: [...known, { key: 'unknown' as const, count: total - knownTotal }].filter(
          ({ count }) => count > 0,
        ),
      };
    })
    .sort((a, b) => b.total - a.total || a.name.localeCompare(b.name));
}

/** Platform totals across the given environments, in fixed platform order. */
export function platformTotals(environments: FleetEnvironment[]) {
  return FLEET_PLATFORMS.map((key) => ({
    key,
    count: environments.reduce(
      (sum, env) => sum + (env.platforms.find((platform) => platform.key === key)?.count ?? 0),
      0,
    ),
  })).filter(({ count }) => count > 0);
}

/** Carried on each arc, and returned as `data` in click and tooltip events. */
export interface FleetNode {
  envUuid: string;
  title: string;
  swatch: string;
  value: number;
}

function renderTooltip(node: FleetNode, detail: string): HTMLElement {
  const root = element('div', 'max-w-64 px-3 py-2.5 font-sans');
  const heading = element(
    'div',
    'flex items-center gap-2 text-xs text-[color:var(--chart-tooltip-muted)]',
  );
  const swatch = element('span', 'h-2 w-2 shrink-0 rounded-full');
  swatch.style.backgroundColor = node.swatch;
  heading.append(swatch, element('span', 'min-w-0 truncate', node.title));
  root.append(
    heading,
    element(
      'div',
      'mt-1 text-xs font-semibold tabular-nums text-[color:var(--chart-tooltip-foreground)]',
      detail,
    ),
  );
  return root;
}

/**
 * Two rings, environment then platform, or a single platform ring when
 * `focused` is set.
 */
export function buildFleetOption({
  environments,
  focused,
  platformLabel,
  describe,
  interactive,
  animate,
}: {
  environments: FleetEnvironment[];
  focused: FleetEnvironment | null;
  platformLabel: (platform: FleetPlatform) => string;
  /** The tooltip's value line, given a node count and its share of the view. */
  describe: (count: number, share: number) => string;
  interactive: boolean;
  animate: boolean;
}): FleetChartOption {
  const scope = focused ? [focused] : environments.filter(({ total }) => total > 0);
  const scopeTotal = scope.reduce((sum, { total }) => sum + total, 0);
  const share = (count: number) => (scopeTotal > 0 ? count / scopeTotal : 0);
  // Emphasis is explicit because ECharts cannot lighten a CSS variable.
  const fill = (color: string) => ({
    itemStyle: { color },
    emphasis: { itemStyle: { color, opacity: 0.78 } },
  });

  const platformArcs = (env: FleetEnvironment) =>
    env.platforms.map(({ key, count }) => ({
      id: `${env.uuid}/${key}`,
      name: platformLabel(key),
      value: count,
      envUuid: env.uuid,
      title: focused ? platformLabel(key) : `${env.name} · ${platformLabel(key)}`,
      swatch: FLEET_PLATFORM_COLOR[key],
      label: { show: share(count) >= MIN_PLATFORM_LABEL_SHARE },
      ...fill(FLEET_PLATFORM_COLOR[key]),
    }));

  const platformRing = {
    r0: '57%',
    r: '74%',
    label: {
      position: 'outside' as const,
      rotate: 0,
      distance: 6,
      color: 'var(--text-2)',
      fontSize: 11,
      fontFamily: 'inherit',
      textBorderWidth: 0,
      // Longer names wrap to fit between the ring and the edge.
      width: 64,
      overflow: 'break' as const,
    },
  };
  const environmentRing = {
    r0: '32%',
    r: '56%',
    label: {
      rotate: 'tangential' as const,
      color: 'var(--text-1)',
      fontSize: 11,
      fontFamily: 'inherit',
      textBorderWidth: 0,
      width: 54,
      overflow: 'truncate' as const,
    },
  };

  return {
    animation: animate,
    animationDuration: 600,
    animationEasing: 'cubicOut',
    animationDurationUpdate: 420,
    tooltip: {
      ...TOOLTIP_PANEL,
      trigger: 'item',
      formatter: (params) => {
        const node = (Array.isArray(params) ? params[0] : params)?.data as FleetNode | undefined;
        if (!node?.title) return '';
        return renderTooltip(node, describe(node.value, share(node.value)));
      },
    },
    series: [
      {
        id: 'fleet',
        type: 'sunburst',
        center: ['50%', '50%'],
        // Drilling is driven by React state, so buttons can do it too.
        nodeClick: false,
        cursor: interactive ? 'pointer' : 'default',
        // Keeps the caller's order; the default sorts platforms by size.
        sort: undefined,
        itemStyle: { borderColor: 'var(--bg-2)', borderWidth: 2 },
        emphasis: { focus: 'none' },
        levels: focused ? [{}, platformRing] : [{}, environmentRing, platformRing],
        data: focused
          ? platformArcs(focused)
          : scope.map((env) => ({
              id: env.uuid,
              name: env.name,
              value: env.total,
              envUuid: env.uuid,
              title: env.name,
              swatch: ENVIRONMENT_COLOR,
              label: { show: share(env.total) >= MIN_ENVIRONMENT_LABEL_SHARE },
              ...fill(ENVIRONMENT_COLOR),
              children: platformArcs(env),
            })),
      },
    ],
  };
}
