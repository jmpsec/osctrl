import type { PipVariant } from '$/components/data/StatusPip';
import type { Difference, DriftStatus, Expected } from '$/api/baselines';

/** Limits the server enforces on expected values. */
export const MAX_COLUMNS = 20;
export const MAX_VALUES = 50;
export const MAX_VALUE_LEN = 256;
const MAX_EXPECTED_SHOWN = 3;

/** Only a matching node is shown as healthy: unknown is never green. */
export function statusVariant(s: DriftStatus): PipVariant {
  switch (s) {
    case 'baseline':
      return 'success';
    case 'drifted':
      return 'danger';
    default:
      return 'dim';
  }
}

export function statusLabel(s: DriftStatus): string {
  switch (s) {
    case 'baseline':
      return 'Matches';
    case 'drifted':
      return 'Drifted';
    case 'unknown':
      return 'Unknown';
    default:
      return 'No baseline';
  }
}

/** One difference as one line, like the drift alert: "driver 550.54 (expected 560.35.*)". */
export function describeDifference(d: Difference): string {
  let expected = d.expected.slice(0, MAX_EXPECTED_SHOWN).join(', ');
  if (d.expected.length > MAX_EXPECTED_SHOWN) expected += `, +${d.expected.length - MAX_EXPECTED_SHOWN} more`;
  return `${d.column} ${d.found === '' ? '(empty)' : d.found} (expected ${expected})`;
}

/**
 * Expected values from a node's stored result: the distinct values of each
 * column, within the server's limits. Non-string values use their JSON text,
 * as the server compares them.
 */
export function expectedFromRows(rows: unknown): { expected: Expected; truncated: boolean } {
  const expected: Expected = {};
  let truncated = false;
  if (!Array.isArray(rows)) return { expected, truncated };
  for (const row of rows) {
    if (row === null || typeof row !== 'object' || Array.isArray(row)) continue;
    for (const [col, raw] of Object.entries(row as Record<string, unknown>)) {
      const v = typeof raw === 'string' ? raw : JSON.stringify(raw);
      // Empty and over-long values cannot be expected values here: report them
      // so the operator knows the source node may not match its own fill.
      if (v === '' || v.length > MAX_VALUE_LEN) {
        truncated = true;
        continue;
      }
      let values = expected[col];
      if (!values) {
        if (Object.keys(expected).length >= MAX_COLUMNS) {
          truncated = true;
          continue;
        }
        values = expected[col] = [];
      }
      if (values.includes(v)) continue;
      if (values.length >= MAX_VALUES) {
        truncated = true;
        continue;
      }
      values.push(v);
    }
  }
  return { expected, truncated };
}
