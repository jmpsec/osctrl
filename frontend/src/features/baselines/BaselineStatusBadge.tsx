import { StatusBadge } from '$/components/data/StatusBadge';
import type { DriftStatus } from '$/api/baselines';
import { statusLabel, statusVariant } from './baselineFormat';

export function BaselineStatusBadge({ status }: { status: DriftStatus }) {
  return <StatusBadge variant={statusVariant(status)} label={statusLabel(status)} />;
}
