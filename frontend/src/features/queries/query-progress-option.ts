import type { BarSeriesOption } from 'echarts/charts';
import type { GridComponentOption } from 'echarts/components';
import type { ComposeOption } from 'echarts/core';
import type { DistributedQuery } from '$/api/types';

export type QueryProgressOption = ComposeOption<BarSeriesOption | GridComponentOption>;

export type ProgressSegment = 'succeeded' | 'errors' | 'pending';

export const PROGRESS_COLOR: Record<ProgressSegment, string> = {
  succeeded: 'var(--success)',
  errors: 'var(--danger)',
  pending: 'var(--border-strong)',
};

export interface QueryProgress extends Record<ProgressSegment, number> {
  expected: number;
  /** Nodes that answered, with either outcome. */
  reported: number;
  /** Length of the whole bar. Exceeds `expected` when extra results arrive. */
  total: number;
}

const safeCount = (value: number) => (Number.isFinite(value) && value > 0 ? value : 0);

/**
 * `executions` counts successes only. osctrl-tls increments either executions or
 * errors for each result (pkg/logging/process.go), so the two add up.
 */
export function toQueryProgress(
  query: Pick<DistributedQuery, 'expected' | 'executions' | 'errors'>,
): QueryProgress {
  const expected = safeCount(query.expected);
  const succeeded = safeCount(query.executions);
  const errors = safeCount(query.errors);
  const reported = succeeded + errors;
  return {
    expected,
    succeeded,
    errors,
    reported,
    pending: Math.max(0, expected - reported),
    total: Math.max(expected, reported),
  };
}

export function buildQueryProgressOption({
  progress,
  animate,
}: {
  progress: QueryProgress;
  animate: boolean;
}): QueryProgressOption {
  return {
    animation: animate,
    animationDuration: 420,
    animationEasing: 'cubicOut',
    animationDurationUpdate: 420,
    grid: { top: 0, right: 0, bottom: 0, left: 0 },
    // An empty bar still needs a non-zero axis.
    xAxis: { type: 'value', show: false, min: 0, max: Math.max(1, progress.total) },
    yAxis: { type: 'category', show: false, data: ['progress'] },
    series: (Object.keys(PROGRESS_COLOR) as ProgressSegment[]).map((segment) => ({
      id: segment,
      type: 'bar' as const,
      stack: 'progress',
      barWidth: '100%',
      // The counts are printed below the bar, so nothing needs a pointer.
      silent: true,
      itemStyle: {
        color: PROGRESS_COLOR[segment],
        borderColor: 'var(--bg-1)',
        // Half of the 2px gap between neighbors. An empty segment has none, as
        // it would otherwise leave a line.
        borderWidth: progress[segment] > 0 ? 1 : 0,
      },
      data: [progress[segment]],
    })),
  };
}
