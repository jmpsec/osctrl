import { useEffect, useRef } from 'react';
import { LineChart } from 'echarts/charts';
import { GridComponent, TooltipComponent } from 'echarts/components';
import { init, use as registerModules, type EChartsType } from 'echarts/core';
import { SVGRenderer } from 'echarts/renderers';
import { buildActivityOption, type ActivityInterval } from './activity-chart-option';
import type { ActivitySeries, ChartPalette } from './DashboardPage';

// Register only what this chart uses so the rest of ECharts is tree-shaken.
registerModules([LineChart, GridComponent, TooltipComponent, SVGRenderer]);

const START_LABELS: Record<ActivityInterval, string> = {
  '12h': '12 hours ago',
  '24h': '24 hours ago',
  '7d': '7 days ago',
};

export interface ActivityLineChartProps {
  series: ActivitySeries;
  intervalLabel: ActivityInterval;
  palette: ChartPalette;
}

export default function ActivityLineChart({
  series,
  intervalLabel,
  palette,
}: ActivityLineChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<EChartsType | null>(null);
  const hoveredIndexRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const chart = init(container, null, { renderer: 'svg' });
    chartRef.current = chart;
    chart.on('updateAxisPointer', (event) => {
      hoveredIndexRef.current = (event as { dataIndex?: number }).dataIndex;
    });

    const observer = new ResizeObserver(() => {
      // Observers also fire on attach; resizing then would cut the entrance
      // animation short.
      if (
        container.clientWidth !== chart.getWidth()
        || container.clientHeight !== chart.getHeight()
      ) {
        chart.resize();
      }
    });
    observer.observe(container);

    return () => {
      observer.disconnect();
      chart.dispose();
      chartRef.current = null;
      hoveredIndexRef.current = undefined;
    };
  }, []);

  useEffect(() => {
    const chart = chartRef.current;
    if (!chart) return;
    chart.setOption(
      buildActivityOption({
        series,
        interval: intervalLabel,
        palette,
        now: Date.now(),
        animate: !window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches,
      }),
    );
    // Redrawing drops the hover markers, and ECharts does not restore them
    // until the pointer reaches another point. The dashboard refreshes on a
    // timer, so put them back under a resting pointer.
    if (hoveredIndexRef.current !== undefined) {
      chart.dispatchAction({
        type: 'highlight',
        seriesId: Object.keys(palette),
        dataIndex: hoveredIndexRef.current,
      });
    }
  }, [series, intervalLabel, palette]);

  return (
    <figure role="img" aria-label="Node activity by category, including reported errors" className="mt-2">
      <div ref={containerRef} className="aspect-[3/1] min-h-[180px] w-full" />
      <figcaption className="-mt-1 flex items-center justify-between px-2 text-xs font-medium tabular-nums text-[color:var(--text-3)]">
        <span>{START_LABELS[intervalLabel]}</span>
        <span>Now</span>
      </figcaption>
    </figure>
  );
}
