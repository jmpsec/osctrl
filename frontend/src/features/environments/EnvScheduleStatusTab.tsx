import { useCallback, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { getScheduleStatus } from '$/api/environments';
import type { ScheduledQueryStatus, ScheduleStatus } from '$/api/types';
import { ScheduleResultsModal } from './ScheduleResultsModal';
import { formatAbsolute, formatInterval, formatRelative } from '$/lib/time';

/** How the saved scheduled and pack queries are doing on the hosts of an environment. */
export function EnvScheduleStatusTab({ env }: { env: string }) {
  const [hours, setHours] = useState(24);
  const [viewing, setViewing] = useState<ScheduledQueryStatus | null>(null);
  const close = useCallback(() => setViewing(null), []);
  const { data, isLoading, error } = useQuery({
    queryKey: ['schedule-status', env, hours],
    queryFn: () => getScheduleStatus(env, hours),
    staleTime: 0,
  });

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-[75ch] text-xs text-[color:var(--text-3)]">
          The saved schedule and packs, on the hosts seen in this period. Snapshot queries send results on every run.
          The others send them only when something changed, so a host without results may be fine.
        </p>
        <label className="flex items-center gap-2 text-xs text-[color:var(--text-2)]">
          Period
          <select
            value={hours}
            onChange={(e) => setHours(Number(e.target.value))}
            className="h-8 rounded-md border border-[color:var(--border)] bg-[color:var(--bg-1)] px-2 text-[color:var(--text-1)]"
          >
            <option value={24}>Last 24 hours</option>
            <option value={168}>Last 7 days</option>
          </select>
        </label>
      </div>
      {isLoading ? (
        <p className="text-sm text-[color:var(--text-3)]">Loading status…</p>
      ) : error || !data ? (
        <p role="alert" className="text-sm text-[color:var(--danger)]">
          {error instanceof Error ? error.message : 'Failed to load the status'}
        </p>
      ) : (
        <StatusTable status={data} onView={setViewing} />
      )}
      {viewing && <ScheduleResultsModal env={env} query={viewing} hours={hours} onClose={close} />}
    </section>
  );
}

function StatusTable({ status, onView }: { status: ScheduleStatus; onView: (q: ScheduledQueryStatus) => void }) {
  if (status.queries.length === 0) {
    return <p className="text-sm text-[color:var(--text-2)]">This environment has no scheduled queries.</p>;
  }
  if (!status.has_logs) {
    return (
      <p className="text-sm text-[color:var(--text-2)]">
        The database has no logs from this environment's hosts in this period. If osctrl sends logs to another
        destination, look for the results there.
      </p>
    );
  }
  return (
    <div className="overflow-x-auto rounded-md border border-[color:var(--border)]">
      <table className="w-full min-w-[720px] table-fixed text-left text-xs">
        <thead className="text-[color:var(--text-3)]">
          <tr>
            <th scope="col" className="w-[26%] px-3 py-2 font-semibold">Query</th>
            <th scope="col" className="w-[70px] px-3 py-2 font-semibold">Every</th>
            <th scope="col" className="w-[90px] px-3 py-2 font-semibold">Results</th>
            <th scope="col" className="w-[160px] px-3 py-2 font-semibold">Hosts reporting</th>
            <th scope="col" className="w-[130px] px-3 py-2 font-semibold">Last result</th>
            <th scope="col" className="px-3 py-2 font-semibold">Errors</th>
          </tr>
        </thead>
        <tbody>
          {status.queries.map((q) => (
            <StatusRow key={JSON.stringify([q.pack, q.query])} query={q} onView={() => onView(q)} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function StatusRow({ query: q, onView }: { query: ScheduledQueryStatus; onView: () => void }) {
  return (
    <tr className="border-t border-[color:var(--border)] align-top text-[color:var(--text-2)]">
      <th scope="row" className="px-3 py-2 font-medium break-words text-[color:var(--text-1)]">
        {q.query}
        {q.pack && <span className="block font-normal text-[color:var(--text-3)]">Pack {q.pack}</span>}
      </th>
      <td className="px-3 py-2 whitespace-nowrap">{formatInterval(q.interval)}</td>
      <td className="px-3 py-2">{q.snapshot ? 'Snapshot' : 'Changes'}</td>
      <td className="px-3 py-2">
        {q.hosts === 0 && q.reporting === 0 ? 'No matching hosts' : `${q.reporting} of ${q.hosts}`}
        {q.tags && <span className="block break-words text-[color:var(--text-3)]">only hosts tagged {q.tags.join(' or ')}</span>}
        {q.shard ? <span className="block text-[color:var(--text-3)]">set to run on {q.shard}%</span> : null}
      </td>
      <td className="px-3 py-2 whitespace-nowrap">
        {q.last_result ? (
          <>
            <span title={formatAbsolute(q.last_result)}>{formatRelative(q.last_result)}</span>
            <button
              type="button"
              aria-label={`View results of ${q.query}${q.pack ? ` in pack ${q.pack}` : ''}`}
              onClick={onView}
              className="ml-2 rounded text-[color:var(--text-link)] hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]"
            >
              View
            </button>
          </>
        ) : (
          '-'
        )}
      </td>
      <td className="px-3 py-2">
        {q.failing === 0 ? (
          'None'
        ) : (
          <>
            <span className="text-[color:var(--danger)]">{q.failing === 1 ? '1 host' : `${q.failing} hosts`}</span>
            {q.last_error_at && <span title={formatAbsolute(q.last_error_at)}>, last {formatRelative(q.last_error_at)} ago</span>}
            <span className="block font-mono-tabular break-words">{q.last_error}</span>
          </>
        )}
      </td>
    </tr>
  );
}
