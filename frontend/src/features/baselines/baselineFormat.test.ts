import { describe, expect, it } from 'vitest';
import { describeDifference, expectedFromRows, statusVariant } from './baselineFormat';
import type { DriftStatus } from '$/api/baselines';

describe('statusVariant', () => {
  it.each([
    ['baseline', 'success'],
    ['drifted', 'danger'],
    ['unknown', 'dim'],
    ['none', 'dim'],
  ] as const)('%s → %s', (s, v) => expect(statusVariant(s)).toBe(v));

  it('shows only a matching node as healthy', () => {
    const all: DriftStatus[] = ['baseline', 'drifted', 'unknown', 'none'];
    expect(all.filter((s) => statusVariant(s) === 'success')).toEqual(['baseline']);
  });
});

describe('describeDifference', () => {
  it.each([
    [{ column: 'driver', found: '550.54', expected: ['560.35.*'] }, 'driver 550.54 (expected 560.35.*)'],
    [{ column: 'v', found: 'x', expected: ['a', 'b', 'c', 'd', 'e'] }, 'v x (expected a, b, c, +2 more)'],
    [{ column: 'driver', found: '', expected: ['1'] }, 'driver (empty) (expected 1)'],
  ])('%o', (d, want) => expect(describeDifference(d)).toBe(want));
});

describe('expectedFromRows', () => {
  it('collects distinct values per column in order', () => {
    expect(expectedFromRows([{ driver: '560.35.03', cuda: '12.4' }, { driver: '560.35.03', cuda: '12.5' }])).toEqual({
      expected: { driver: ['560.35.03'], cuda: ['12.4', '12.5'] },
      truncated: false,
    });
  });

  it('compares numbers by their JSON text, as the server does', () => {
    expect(expectedFromRows([{ count: 8 }]).expected).toEqual({ count: ['8'] });
  });

  it('reports skipped long and empty values as truncated', () => {
    expect(expectedFromRows([{ a: 'x'.repeat(300), c: 'ok' }]).truncated).toBe(true);
    expect(expectedFromRows([{ b: '', c: 'ok' }]).truncated).toBe(true);
  });

  it('caps columns at 20', () => {
    const row = Object.fromEntries(Array.from({ length: 25 }, (_, i) => [`c${i}`, 'v']));
    const out = expectedFromRows([row]);
    expect(Object.keys(out.expected)).toHaveLength(20);
    expect(out.truncated).toBe(true);
  });

  it('caps values at 50 per column', () => {
    const out = expectedFromRows(Array.from({ length: 60 }, (_, i) => ({ v: String(i) })));
    expect(out.expected.v).toHaveLength(50);
    expect(out.truncated).toBe(true);
  });

  it('skips values over 256 characters and empty ones, dropping empty columns', () => {
    expect(expectedFromRows([{ a: 'x'.repeat(300), b: '', c: 'ok' }]).expected).toEqual({ c: ['ok'] });
  });

  it.each([[null], [{}], [[1, 2]], ['rows']])('ignores %o', (rows) => {
    expect(expectedFromRows(rows)).toEqual({ expected: {}, truncated: false });
  });
});
