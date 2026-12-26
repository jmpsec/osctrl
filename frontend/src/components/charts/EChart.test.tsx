import { StrictMode, createRef } from 'react';
import { render, waitFor } from '@testing-library/react';
import { BarChart } from 'echarts/charts';
import { GridComponent } from 'echarts/components';
import { use as registerModules, type EChartsCoreOption, type EChartsType } from 'echarts/core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { element, prefersReducedMotion } from './chart-utils';
import { EChart } from './EChart';

registerModules([BarChart, GridComponent]);

function bars(...colors: string[]) {
  return {
    animation: false,
    xAxis: { type: 'category', data: ['a'] },
    yAxis: { type: 'value' },
    series: colors.map((color) => ({ id: color, type: 'bar', data: [1], itemStyle: { color } })),
  };
}

describe('EChart', () => {
  const OriginalResizeObserver = globalThis.ResizeObserver;
  let width = 600;
  let notifyResize: () => void;
  const disconnect = vi.fn();

  beforeEach(() => {
    width = 600;
    disconnect.mockClear();
    vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockImplementation(() => width);
    vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(200);
    // The test setup's stub is writable but not configurable, so assign it.
    globalThis.ResizeObserver = class {
      constructor(callback: ResizeObserverCallback) {
        notifyResize = () => callback([], this);
      }
      observe() {}
      unobserve() {}
      disconnect = disconnect;
    };
  });
  afterEach(() => {
    vi.restoreAllMocks();
    globalThis.ResizeObserver = OriginalResizeObserver;
  });

  const fills = (container: HTMLElement, color: string) =>
    container.querySelectorAll(`path[fill="${color}"]`).length;

  it('draws an SVG, exposes the instance and disposes it on unmount', () => {
    const chartRef = createRef<EChartsType>();
    const { container, unmount } = render(
      <EChart option={bars('#111111')} className="h-10" chartRef={chartRef} />,
    );
    const chart = chartRef.current!;

    expect(container.querySelector('svg')).not.toBeNull();
    expect(fills(container, '#111111')).toBe(1);

    unmount();
    expect(chart.isDisposed()).toBe(true);
    expect(chartRef.current).toBeNull();
    expect(disconnect).toHaveBeenCalledOnce();
  });

  it('draws after a Strict Mode remount', () => {
    const chartRef = createRef<EChartsType>();
    const { container } = render(
      <StrictMode>
        <EChart option={bars('#111111')} className="h-10" chartRef={chartRef} />
      </StrictMode>,
    );

    expect(chartRef.current).not.toBeNull();
    // ECharts leaves this undefined, not false, on a live chart.
    expect(chartRef.current!.isDisposed()).toBeFalsy();
    expect(fills(container, '#111111')).toBe(1);
  });

  it('updates in place, dropping removed series only with replaceMerge', async () => {
    const chartRef = createRef<EChartsType>();
    const chart = (option: EChartsCoreOption, replaceMerge?: string) => (
      <EChart option={option} className="h-10" chartRef={chartRef} replaceMerge={replaceMerge} />
    );
    const { container, rerender } = render(chart(bars('#111111', '#222222')));
    const instance = chartRef.current;

    rerender(chart(bars('#111111')));
    instance!.getZr().flush();
    expect(fills(container, '#222222')).toBe(1);

    rerender(chart(bars('#111111'), 'series'));
    await waitFor(() => expect(fills(container, '#222222')).toBe(0));
    expect(chartRef.current).toBe(instance);
  });

  it('resizes only when the container size really changed', () => {
    const chartRef = createRef<EChartsType>();
    render(<EChart option={bars('#111111')} className="h-10" chartRef={chartRef} />);
    const resize = vi.spyOn(chartRef.current!, 'resize');

    notifyResize();
    expect(resize).not.toHaveBeenCalled();

    width = 400;
    notifyResize();
    expect(resize).toHaveBeenCalledOnce();
    expect(chartRef.current!.getWidth()).toBe(400);
  });

  it('swaps event handlers without recreating or redrawing the chart', () => {
    const chartRef = createRef<EChartsType>();
    const option = bars('#111111');
    const first = vi.fn();
    const second = vi.fn();
    const chart = (events?: { highlight: (event: { type: string }) => void }) => (
      <EChart option={option} className="h-10" chartRef={chartRef} events={events} />
    );
    const { rerender } = render(chart({ highlight: first }));
    const instance = chartRef.current!;
    const setOption = vi.spyOn(instance, 'setOption');
    const highlight = () => {
      instance.dispatchAction({ type: 'highlight', seriesIndex: 0, dataIndex: 0 });
      instance.getZr().flush();
    };

    highlight();
    expect(first).toHaveBeenCalledOnce();

    rerender(chart({ highlight: second }));
    highlight();
    expect(first).toHaveBeenCalledOnce();
    expect(second).toHaveBeenCalledOnce();

    rerender(chart());
    highlight();
    expect(second).toHaveBeenCalledOnce();
    expect(chartRef.current).toBe(instance);
    expect(setOption).not.toHaveBeenCalled();
  });
});

describe('chart utils', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('keeps untrusted tooltip text as text', () => {
    const node = element('span', 'x', '<img src=x>');
    expect(node.children).toHaveLength(0);
    expect(node.textContent).toBe('<img src=x>');
  });

  it('reads the reduced-motion preference, defaulting to motion', () => {
    vi.stubGlobal('matchMedia', undefined);
    expect(prefersReducedMotion()).toBe(false);
    vi.stubGlobal('matchMedia', (query: string) => ({ matches: query.includes('reduce') }));
    expect(prefersReducedMotion()).toBe(true);
  });
});
