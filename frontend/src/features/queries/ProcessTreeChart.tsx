import { useEffect, useEffectEvent, useMemo, useRef } from 'react';
import { TreeChart } from 'echarts/charts';
import { TooltipComponent } from 'echarts/components';
import { use as registerModules, type EChartsType } from 'echarts/core';
import { useTranslation } from 'react-i18next';
import { EChart } from '$/components/charts/EChart';
import { useLocale } from '$/i18n/useLocale';
import { visibleProcesses, type ProcessTree } from './process-tree';
import { buildProcessTreeOption, isLabelOf, type ProcessTreeDatum } from './process-tree-option';

registerModules([TreeChart, TooltipComponent]);

// Shades the left and right edges while there is more to scroll to. The first
// two layers move with the content and cover the shades at either end.
const SCROLLER = [
  'min-h-0 overflow-auto rounded-md border border-[color:var(--border)] bg-[color:var(--bg-1)]',
  '[background-image:linear-gradient(var(--bg-1),var(--bg-1)),linear-gradient(var(--bg-1),var(--bg-1)),linear-gradient(to_right,var(--border-strong),transparent),linear-gradient(to_left,var(--border-strong),transparent)]',
  '[background-position:left,right,left,right] bg-no-repeat',
  '[background-size:24px_100%,24px_100%,12px_100%,12px_100%]',
  '[background-attachment:local,local,scroll,scroll]',
].join(' ');

export interface ProcessTreeChartProps {
  tree: ProcessTree;
  expanded: ReadonlySet<number>;
  host: string;
  onToggle: (pid: number) => void;
}

/** Pointer-only view of the tree; ProcessTreeList is the keyboard equivalent. */
export default function ProcessTreeChart({ tree, expanded, host, onToggle }: ProcessTreeChartProps) {
  const { t } = useTranslation();
  const { formatNumber } = useLocale();

  const chartRef = useRef<EChartsType | null>(null);
  const scrollerRef = useRef<HTMLDivElement>(null);
  const figureRef = useRef<HTMLElement>(null);
  const drawnTreeRef = useRef<ProcessTree | null>(null);
  const anchorRef = useRef<{ pid: number; top: number } | null>(null);

  const { option, width, height, shown } = useMemo(
    () => buildProcessTreeOption({
      tree,
      expanded,
      host,
      labels: {
        unnamed: t('charts.processTree.unnamed'),
        pid: t('charts.processTree.pid'),
        parent: t('charts.processTree.parentPid'),
        path: t('charts.processTree.path'),
        cmdline: t('charts.processTree.cmdline'),
        descendants: t('charts.processTree.descendants'),
      },
      frame: () => figureRef.current?.getBoundingClientRect() ?? { left: 0, top: 0 },
    }),
    [tree, expanded, host, t],
  );
  const open = useMemo(() => visibleProcesses(tree, expanded).length, [tree, expanded]);

  /** The drawn label of a process, or of the host, which is drawn first. */
  const labelRect = (pid?: number) => {
    const texts = Array.from(figureRef.current?.querySelectorAll('svg text') ?? []);
    const label = pid === undefined
      ? texts[0]
      : texts.find(({ textContent }) => isLabelOf(pid, textContent ?? ''));
    return label?.getBoundingClientRect();
  };

  const events = {
    click: ({ data }: { data?: Partial<ProcessTreeDatum> }) => {
      if (data?.pid === undefined || !tree.byPid.get(data.pid)?.children.length) return;
      const top = labelRect(data.pid)?.top;
      anchorRef.current = top === undefined ? null : { pid: data.pid, top };
      onToggle(data.pid);
    },
  };

  // Rows move when branches open. Keep the clicked process under the pointer;
  // otherwise start at the host, which sits halfway down. A data refresh leaves
  // the scroll position alone.
  const settleScroll = useEffectEvent(() => {
    const chart = chartRef.current;
    const scroller = scrollerRef.current;
    if (!chart || !scroller) return;
    // Draw at the new size now, so the labels can be measured.
    chart.resize();
    chart.getZr().flush();
    const anchor = anchorRef.current;
    const refreshed = drawnTreeRef.current !== null && drawnTreeRef.current !== tree;
    anchorRef.current = null;
    drawnTreeRef.current = tree;
    if (anchor) {
      scroller.scrollTop += (labelRect(anchor.pid)?.top ?? anchor.top) - anchor.top;
    } else if (!refreshed) {
      const box = scroller.getBoundingClientRect();
      scroller.scrollTop += (labelRect()?.top ?? box.top) - box.top - box.height / 2;
      scroller.scrollLeft = 0;
    }
  });
  useEffect(() => settleScroll(), [option]);

  return (
    <>
      {shown < open && (
        <p className="shrink-0 text-xs text-[color:var(--text-2)]">
          {t('charts.processTree.chartLimited', {
            shown: formatNumber(shown),
            open: formatNumber(open),
          })}
        </p>
      )}
      <div ref={scrollerRef} dir="ltr" className={SCROLLER}>
        <figure
          ref={figureRef}
          role="img"
          aria-label={t('charts.processTree.chartLabel', {
            host,
            shown: formatNumber(shown),
            total: formatNumber(tree.byPid.size),
          })}
          style={{ width, height }}
        >
          <EChart
            option={option}
            events={events}
            chartRef={chartRef}
            replaceMerge="series"
            className="h-full w-full"
          />
        </figure>
      </div>
    </>
  );
}
