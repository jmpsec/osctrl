import { render, screen } from '@testing-library/react';
import { getInstanceByDom } from 'echarts/core';
import { beforeAll, describe, expect, it } from 'vitest';
import { i18n } from '$/i18n/i18n';
import QueryProgressBar from './QueryProgressBar';
import { buildQueryProgressOption, toQueryProgress } from './query-progress-option';

// 'cimode' makes t() return its key, so these tests do not depend on wording.
beforeAll(async () => {
  await i18n.changeLanguage('cimode');
});

const query = { expected: 10, executions: 6, errors: 1, active: true };

describe('toQueryProgress', () => {
  it.each([
    ['in progress', [10, 6, 1], { succeeded: 6, errors: 1, pending: 3, total: 10 }],
    ['finished', [10, 8, 2], { succeeded: 8, errors: 2, pending: 0, total: 10 }],
    ['more results than expected', [5, 6, 1], { succeeded: 6, errors: 1, pending: 0, total: 7 }],
    ['no targets', [0, 0, 0], { succeeded: 0, errors: 0, pending: 0, total: 0 }],
    ['results without targets', [0, 2, 0], { succeeded: 2, errors: 0, pending: 0, total: 2 }],
    ['invalid counts', [-1, NaN, 2], { succeeded: 0, errors: 2, pending: 0, total: 2 }],
  ])('%s', (_name, [expected, executions, errors], result) => {
    const progress = toQueryProgress({ expected, executions, errors });

    expect(progress).toMatchObject(result);
    expect(progress.succeeded + progress.errors + progress.pending).toBe(progress.total);
  });
});

describe('buildQueryProgressOption', () => {
  it('stacks the segments over the full width', () => {
    const option = buildQueryProgressOption({ progress: toQueryProgress(query), animate: false });

    expect(option.animation).toBe(false);
    expect(option.xAxis).toMatchObject({ min: 0, max: 10 });
    expect(option.series).toMatchObject([
      { id: 'succeeded', stack: 'progress', data: [6] },
      { id: 'errors', stack: 'progress', data: [1] },
      { id: 'pending', stack: 'progress', data: [3] },
    ]);
  });

  it('keeps a valid axis with no data', () => {
    const progress = toQueryProgress({ expected: 0, executions: 0, errors: 0 });
    expect(buildQueryProgressOption({ progress, animate: true }).xAxis).toMatchObject({ max: 1 });
  });
});

describe('QueryProgressBar', () => {
  const counts = () => screen.getAllByRole('listitem').map((item) => item.textContent);

  it('prints the counts and updates the same chart in place', () => {
    const { rerender } = render(<QueryProgressBar query={query} />);
    const chart = getInstanceByDom(screen.getByRole('img').firstElementChild as HTMLElement);
    expect(counts()).toEqual([
      'charts.queryProgress.succeeded6',
      'charts.queryProgress.errors1',
      'charts.queryProgress.pending3',
    ]);

    rerender(<QueryProgressBar query={{ ...query, executions: 9 }} />);

    expect(getInstanceByDom(screen.getByRole('img').firstElementChild as HTMLElement)).toBe(chart);
    expect(chart?.getOption().series).toMatchObject([{ data: [9] }, { data: [1] }, { data: [0] }]);
    expect(counts()[0]).toBe('charts.queryProgress.succeeded9');
  });

  it('rounds the percentage down without losing a point to floating point', async () => {
    await i18n.changeLanguage('en');
    const { rerender } = render(<QueryProgressBar query={{ ...query, expected: 50, executions: 29, errors: 0 }} />);
    expect(screen.getByText('29 of 50 nodes reported (58%)')).toBeInTheDocument();
    rerender(<QueryProgressBar query={{ ...query, expected: 1000, executions: 999, errors: 0 }} />);
    expect(screen.getByText('999 of 1,000 nodes reported (99%)')).toBeInTheDocument();
    await i18n.changeLanguage('cimode');
  });

  it('stops calling nodes pending once the query is inactive', () => {
    render(<QueryProgressBar query={{ ...query, active: false }} />);
    expect(counts()[2]).toBe('charts.queryProgress.noResponse3');
  });

  it('says so when more results arrive than expected', () => {
    render(<QueryProgressBar query={{ ...query, executions: 12 }} />);
    expect(screen.getByText('charts.queryProgress.summaryOver')).toBeInTheDocument();
  });

  it('has loading, error and empty states', () => {
    const { rerender } = render(<QueryProgressBar query={undefined} />);
    expect(screen.getByRole('status')).toBeInTheDocument();
    rerender(<QueryProgressBar query={undefined} isError />);
    expect(screen.getByRole('alert')).toBeInTheDocument();
    rerender(<QueryProgressBar query={{ ...query, expected: 0, executions: 0, errors: 0 }} />);
    expect(screen.getByText('charts.queryProgress.empty')).toBeInTheDocument();
  });
});
