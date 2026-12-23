import type { TreeSeriesOption } from 'echarts/charts';
import type { TooltipComponentOption } from 'echarts/components';
import type { ComposeOption } from 'echarts/core';
import { element, TOOLTIP_PANEL } from '$/components/charts/chart-utils';
import { formatLocaleNumber } from '$/i18n/useLocale';
import type { ProcessNode, ProcessTree } from './process-tree';

export type ProcessTreeOption = ComposeOption<TreeSeriesOption | TooltipComponentOption>;
type SeriesNode = NonNullable<TreeSeriesOption['data']>[number];

/** A drawn node. `pid` is absent on the host, which is the single root. */
export interface ProcessTreeDatum extends SeriesNode {
  id: string;
  name: string;
  pid?: number;
  children: ProcessTreeDatum[];
}

export interface ProcessTreeLabels {
  unnamed: string;
  pid: string;
  parent: string;
  path: string;
  cmdline: string;
  descendants: string;
}

/** Drawing limits. The list view has no depth limit and pages its rows. */
export const MAX_CHART_NODES = 400;
export const MAX_CHART_DEPTH = 30;

const ROW_HEIGHT = 24;
const LEVEL_WIDTH = 260;
const MARGIN = 16;
const LABEL_COLUMNS = 24;
const TOOLTIP_GAP = 12;

/** Fits one line: SVG text has no overflow, and a newline would add a row. */
function shortLabel(value: string): string {
  const clean = value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ').trim();
  let columns = 0;
  let out = '';
  for (const char of clean) {
    // CJK and emoji are about twice as wide.
    columns += char.codePointAt(0)! >= 0x1100 ? 2 : 1;
    if (columns > LABEL_COLUMNS) return `${out}…`;
    out += char;
  }
  return out;
}

/**
 * Whether a drawn label is this process's. Names are untrusted and may contain
 * another PID, so only the last parentheses count. Some locales group the count
 * after them with a space.
 */
export function isLabelOf(pid: number, label: string): boolean {
  return new RegExp(`\\(${pid}\\)( \\+[^()]+)?$`).test(label);
}

function renderTooltip(node: ProcessNode, labels: ProcessTreeLabels): HTMLElement {
  const root = element('div', 'w-80 max-w-full px-3 py-2.5 font-sans whitespace-normal');
  root.append(
    element(
      'div',
      'mb-2 break-all text-xs font-semibold text-[color:var(--chart-tooltip-foreground)]',
      node.name || labels.unnamed,
    ),
  );
  const list = element('dl', 'space-y-1.5 text-xs');
  const rows: Array<[string, string]> = [
    [labels.pid, String(node.pid)],
    [labels.parent, node.parentPid === null ? '' : String(node.parentPid)],
    [labels.path, node.path],
    [labels.cmdline, node.cmdline],
    [labels.descendants, node.descendants > 0 ? formatLocaleNumber(node.descendants) : ''],
  ];
  for (const [label, value] of rows) {
    if (!value) continue;
    const row = element('div', 'flex gap-3');
    row.append(
      element('dt', 'w-24 shrink-0 text-[color:var(--chart-tooltip-muted)]', label),
      element(
        'dd',
        'line-clamp-6 min-w-0 break-all font-mono-tabular text-[color:var(--chart-tooltip-foreground)]',
        value,
      ),
    );
    list.append(row);
  }
  root.append(list);
  return root;
}

/**
 * Maps the open part of a process tree onto an ECharts tree.
 *
 * Only visible processes are passed in and React owns what is open, so ECharts
 * never lays out (recursively) a tree larger than the limits above. The host is
 * the root, because an ECharts tree draws a single one.
 */
export function buildProcessTreeOption({
  tree,
  expanded,
  host,
  labels,
  frame,
}: {
  tree: ProcessTree;
  expanded: ReadonlySet<number>;
  host: string;
  labels: ProcessTreeLabels;
  /** Where the chart is in the window, to keep the tooltip on screen. */
  frame: () => { left: number; top: number };
}): { option: ProcessTreeOption; width: number; height: number; shown: number } {
  const root: ProcessTreeDatum = {
    id: 'host',
    name: shortLabel(host),
    children: [],
    itemStyle: { color: 'var(--text-2)', borderColor: 'var(--text-2)' },
    label: { fontWeight: 600 },
  };

  // Breadth first, so the limit trims the deepest levels.
  const queue = tree.roots.map((node) => ({ node, siblings: root.children }));
  let shown = 0;
  let depth = 0;
  for (let i = 0; i < queue.length && shown < MAX_CHART_NODES; i += 1) {
    const { node, siblings } = queue[i];
    const open = expanded.has(node.pid) && node.depth + 1 < MAX_CHART_DEPTH;
    const closed = node.children.length > 0 && !open;
    const itemStyle = {
      color: closed ? 'var(--signal)' : 'var(--bg-1)',
      borderColor: node.children.length > 0 ? 'var(--signal)' : 'var(--text-3)',
    };
    const datum: ProcessTreeDatum = {
      id: String(node.pid),
      pid: node.pid,
      name: `${shortLabel(node.name) || labels.unnamed} (${node.pid})${
        closed ? ` +${formatLocaleNumber(node.descendants)}` : ''
      }`,
      children: [],
      itemStyle,
      // Explicit, because ECharts otherwise derives hover colors by parsing
      // the base color, which it cannot do for a CSS variable.
      emphasis: { itemStyle: { ...itemStyle, borderWidth: 3 } },
    };
    siblings.push(datum);
    shown += 1;
    depth = Math.max(depth, node.depth + 1);
    if (open) for (const child of node.children) queue.push({ node: child, siblings: datum.children });
  }

  // ECharts spaces neighbours one unit apart and cousins two, then scales the
  // result to the height. This is the most units that can need.
  let units = 1;
  let lastParent: ProcessTreeDatum | null = null;
  const stack = [{ datum: root, parent: root }];
  while (stack.length > 0) {
    const { datum, parent } = stack.pop()!;
    if (datum.children.length === 0) {
      if (lastParent) units += lastParent === parent ? 1 : 2;
      lastParent = parent;
    }
    for (const child of datum.children) stack.push({ datum: child, parent: datum });
  }

  const option: ProcessTreeOption = {
    // Opening a branch moves every row, which is easier to follow unanimated.
    animation: false,
    tooltip: {
      ...TOOLTIP_PANEL,
      trigger: 'item',
      // The chart scrolls in a box that would clip a tooltip inside it, so it
      // goes in the body and is held to the window instead of the chart.
      appendTo: 'body',
      confine: false,
      position: ([x, y], _params, _node, _rect, { contentSize }) => {
        const { left, top } = frame();
        const fit = (at: number, size: number, limit: number) =>
          Math.max(TOOLTIP_GAP, Math.min(at + TOOLTIP_GAP, limit - size - TOOLTIP_GAP));
        return [
          fit(left + x, contentSize[0], window.innerWidth) - left,
          fit(top + y, contentSize[1], window.innerHeight) - top,
        ];
      },
      formatter: (params) => {
        const { pid } = (Array.isArray(params) ? params[0] : params).data as ProcessTreeDatum;
        const node = pid === undefined ? undefined : tree.byPid.get(pid);
        return node ? renderTooltip(node, labels) : '';
      },
    },
    series: [
      {
        // No id, so replaceMerge makes a new series for every update. Updating
        // a tree in place throws in ECharts 6 when a branch two levels deep is
        // removed without animation, and leaves the branch line behind.
        type: 'tree',
        orient: 'LR',
        top: 0,
        bottom: 0,
        left: MARGIN,
        right: LEVEL_WIDTH,
        expandAndCollapse: false,
        initialTreeDepth: -1,
        symbol: 'circle',
        symbolSize: 9,
        edgeShape: 'polyline',
        // Past the longest label, so branches do not cross text.
        edgeForkPosition: '93%',
        lineStyle: { color: 'var(--border-strong)', width: 1 },
        itemStyle: { borderWidth: 2 },
        label: {
          position: 'right',
          distance: 6,
          color: 'var(--text-1)',
          fontSize: 12,
          fontFamily: 'Inter, system-ui, sans-serif',
          // Hides the branch line behind the text of an open process.
          backgroundColor: 'var(--bg-1)',
          padding: [2, 4],
          formatter: ({ name }) => name,
        },
        emphasis: {
          itemStyle: { color: 'var(--text-2)', borderColor: 'var(--text-2)' },
          lineStyle: { color: 'var(--border-strong)', width: 1 },
        },
        data: [root],
      },
    ],
  };
  return {
    option,
    width: MARGIN + LEVEL_WIDTH * (depth + 1),
    height: Math.max(units * ROW_HEIGHT, 120),
    shown,
  };
}
