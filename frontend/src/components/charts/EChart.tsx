import { useEffect, useEffectEvent, useRef, type RefObject } from 'react';
import {
  init,
  use as registerModules,
  type EChartsCoreOption,
  type EChartsType,
} from 'echarts/core';
import { SVGRenderer } from 'echarts/renderers';

// Callers register the series and components they draw, so the rest of ECharts
// is tree-shaken.
registerModules([SVGRenderer]);

/** Keyed by ECharts event name. Annotate each handler's event parameter. */
export type EChartEvents = Record<string, (event: never) => void>;

export interface EChartProps {
  /** Merged into the chart whenever its identity changes, so memoize it. */
  option: EChartsCoreOption;
  /** Must give the container a height. */
  className: string;
  /** Handlers are rebound when they change; the chart is kept. */
  events?: EChartEvents;
  /**
   * Component types to replace instead of merge, such as 'series'. Needed when
   * an update can remove items, which a merge would leave on screen.
   */
  replaceMerge?: string | string[];
  /**
   * Receives the live instance. It is set, with the option applied, by the time
   * the parent's own effects run, and is null after unmount.
   */
  chartRef?: RefObject<EChartsType | null>;
}

/** Owns an ECharts instance. The caller supplies the accessible name and text. */
export function EChart({ option, className, events, replaceMerge, chartRef }: EChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const instanceRef = useRef<EChartsType | null>(null);

  const publish = useEffectEvent((chart: EChartsType | null) => {
    instanceRef.current = chart;
    if (chartRef) chartRef.current = chart;
  });

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const chart = init(container, null, { renderer: 'svg' });
    publish(chart);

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
      publish(null);
    };
  }, []);

  useEffect(() => {
    const chart = instanceRef.current;
    if (!chart || !events) return;
    const entries = Object.entries(events) as Array<[string, (event: unknown) => void]>;
    for (const [name, handler] of entries) chart.on(name, handler);
    return () => {
      // On unmount the chart is disposed first, which drops its handlers.
      if (chart.isDisposed()) return;
      for (const [name, handler] of entries) chart.off(name, handler);
    };
  }, [events]);

  const applyOption = useEffectEvent((next: EChartsCoreOption) => {
    instanceRef.current?.setOption(next, { replaceMerge });
  });
  useEffect(() => applyOption(option), [option]);

  // Charts keep their left-to-right layout in every language. Inheriting rtl would
  // also flip SVG text anchors and move labels onto the marks.
  return <div ref={containerRef} dir="ltr" className={className} />;
}
