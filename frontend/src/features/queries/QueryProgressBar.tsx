import { useMemo } from 'react';
import { BarChart } from 'echarts/charts';
import { GridComponent } from 'echarts/components';
import { use as registerModules } from 'echarts/core';
import { CircleAlert, CircleCheck, Clock, type LucideIcon } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { DistributedQuery } from '$/api/types';
import { prefersReducedMotion } from '$/components/charts/chart-utils';
import { EChart } from '$/components/charts/EChart';
import { useLocale } from '$/i18n/useLocale';
import {
  buildQueryProgressOption,
  PROGRESS_COLOR,
  toQueryProgress,
  type ProgressSegment,
} from './query-progress-option';

registerModules([BarChart, GridComponent]);

const SEGMENTS: Array<{ key: ProgressSegment; icon: LucideIcon }> = [
  { key: 'succeeded', icon: CircleCheck },
  { key: 'errors', icon: CircleAlert },
  { key: 'pending', icon: Clock },
];

export interface QueryProgressBarProps {
  /** undefined while loading. */
  query:
    | Pick<DistributedQuery, 'expected' | 'executions' | 'errors' | 'active'>
    | undefined;
  isError?: boolean;
}

export default function QueryProgressBar({ query, isError = false }: QueryProgressBarProps) {
  const { t } = useTranslation();
  const { formatNumber } = useLocale();

  const expected = query?.expected ?? 0;
  const executions = query?.executions ?? 0;
  const errors = query?.errors ?? 0;
  // Keyed on the counts, so a poll that changes nothing does not redraw.
  const progress = useMemo(
    () => toQueryProgress({ expected, executions, errors }),
    [expected, executions, errors],
  );
  const option = useMemo(
    () => buildQueryProgressOption({ progress, animate: !prefersReducedMotion() }),
    [progress],
  );

  if (!query) {
    return isError ? (
      <p role="alert" className="text-xs text-[color:var(--danger)]">
        {t('charts.queryProgress.error')}
      </p>
    ) : (
      <div role="status" aria-label={t('charts.queryProgress.loading')} className="h-12 animate-pulse rounded-md bg-[color:var(--bg-3)]" />
    );
  }

  if (progress.total === 0) {
    return (
      <p className="text-xs text-[color:var(--text-3)]">{t('charts.queryProgress.empty')}</p>
    );
  }

  const values = {
    reported: formatNumber(progress.reported),
    expected: formatNumber(progress.expected),
  };
  const summary =
    progress.reported > progress.expected
      ? t('charts.queryProgress.summaryOver', values)
      : t('charts.queryProgress.summary', {
          ...values,
          count: progress.expected,
          // Rounded down so that 100% means every node answered.
          percent: formatNumber(
            Math.floor((progress.reported * 100) / progress.expected) / 100,
            { style: 'percent' },
          ),
        });
  const segments = SEGMENTS.map(({ key, icon }) => ({
    key,
    icon,
    count: formatNumber(progress[key]),
    // Nodes that have not answered an inactive query never will.
    label: t(
      key === 'pending' && !query.active
        ? 'charts.queryProgress.noResponse'
        : `charts.queryProgress.${key}`,
    ),
  }));

  return (
    <div className="space-y-2">
      <p className="text-xs font-medium tabular-nums text-[color:var(--text-1)]">{summary}</p>
      <figure
        role="img"
        aria-label={`${summary}. ${segments.map(({ label, count }) => `${label}: ${count}`).join(', ')}`}
      >
        <EChart
          option={option}
          className="h-3 w-full overflow-hidden rounded-full bg-[color:var(--bg-3)]"
        />
      </figure>
      <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
        {segments.map(({ key, icon: Icon, label, count }) => (
          <li key={key} className="flex items-center gap-1.5 text-[color:var(--text-2)]">
            <Icon
              aria-hidden
              className="size-3.5 shrink-0"
              style={{ color: key === 'pending' ? 'var(--text-3)' : PROGRESS_COLOR[key] }}
            />
            {label}
            <strong className="font-medium tabular-nums text-[color:var(--text-1)]">{count}</strong>
          </li>
        ))}
      </ul>
    </div>
  );
}
