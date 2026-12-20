import { Link } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { Crosshair } from 'lucide-react';
import { getNodeDrift, type DriftStatus } from '$/api/baselines';
import { EmptyState } from '$/components/data/EmptyState';
import { Skeleton } from '$/components/data/Skeleton';
import { formatRelative } from '$/lib/time';
import { BaselineStatusBadge } from './BaselineStatusBadge';
import { describeDifference } from './baselineFormat';

const TH = 'px-4 py-2.5 text-start text-xs font-medium uppercase tracking-wide text-[color:var(--text-2)]';
const TD = 'px-4 py-2 text-xs';

const OVERALL: Record<DriftStatus, string> = {
  baseline: 'Matches all baselines',
  drifted: 'Drifted',
  unknown: 'Unknown',
  none: 'No baseline applies to this node',
};

/** One node's status against every baseline that applies to it, read live. */
export function NodeBaselinesTab({ env, uuid }: { env: string; uuid: string }) {
  const { data, isLoading, error } = useQuery({
    queryKey: ['node-drift', env, uuid],
    queryFn: () => getNodeDrift(env, uuid),
    staleTime: 30_000,
  });

  if (isLoading) {
    return <div className="space-y-2">{Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}</div>;
  }
  if (error || !data) {
    return <EmptyState icon={<Crosshair />} title="Could not load baselines" description={error instanceof Error ? error.message : undefined} />;
  }
  if (data.status === 'none') {
    return <EmptyState icon={<Crosshair />} title={OVERALL.none} />;
  }
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2 text-sm text-[color:var(--text-1)]">
        <BaselineStatusBadge status={data.status} /> {OVERALL[data.status]}
      </div>
      <p className="text-xs text-[color:var(--text-3)]">
        A scheduler should place work on this node only when the status is Matches.
      </p>
      <div className="overflow-hidden rounded-lg border border-[color:var(--border)] bg-[color:var(--bg-1)]">
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="border-b border-[color:var(--border)] bg-[color:var(--bg-0)]">
              <th scope="col" className={TH}>Baseline</th>
              <th scope="col" className={TH}>Status</th>
              <th scope="col" className={TH}>Details</th>
              <th scope="col" className={TH}>Drifting since</th>
              <th scope="col" className={TH}>Collected</th>
            </tr>
          </thead>
          <tbody>
            {data.baselines.map((b) => (
              <tr key={b.baseline_id} className="border-b border-[color:var(--border)] align-top last:border-0">
                <td className={TD}>
                  <Link to="/_app/env/$env/baselines" params={{ env }} search={{ baseline: b.baseline_id }}
                    className="text-[color:var(--text-link)] hover:underline">
                    {b.baseline_name}
                  </Link>
                </td>
                <td className={TD}><BaselineStatusBadge status={b.status} /></td>
                <td className={`${TD} font-mono`}>
                  {b.differences?.length ? b.differences.map(describeDifference).join('; ') : b.reason}
                </td>
                <td className={TD}>{b.drifted_since ? <span title={b.drifted_since}>{formatRelative(b.drifted_since)}</span> : '—'}</td>
                <td className={TD}>{b.collected_at ? <span title={b.collected_at}>{formatRelative(b.collected_at)}</span> : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
