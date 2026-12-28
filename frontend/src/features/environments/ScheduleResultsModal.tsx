import { useInfiniteQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { getScheduleResults } from '$/api/environments';
import type { ScheduledQueryResult, ScheduledQueryStatus } from '$/api/types';
import { buttonClasses } from '$/components/atoms/Button';
import { ModalShell } from '$/components/feedback/ModalShell';
import { formatAbsolute } from '$/lib/time';

const ACTIONS: Record<string, string> = { snapshot: 'Snapshot', added: 'Added', removed: 'Removed' };

const cell = (v: unknown) => (v === undefined || v === null ? '' : typeof v === 'object' ? JSON.stringify(v) : String(v));

/** The results the hosts of an environment sent for one scheduled query, newest first. */
export function ScheduleResultsModal({
  env,
  query,
  hours,
  onClose,
}: {
  env: string;
  query: ScheduledQueryStatus;
  hours: number;
  onClose: () => void;
}) {
  const { data, error, hasNextPage, fetchNextPage, isFetching } = useInfiniteQuery({
    queryKey: ['schedule-results', env, query.pack, query.query, hours],
    queryFn: ({ pageParam }) => getScheduleResults(env, query, hours, pageParam),
    initialPageParam: 0,
    getNextPageParam: (page) => page.next || undefined,
    staleTime: 0,
  });
  const items = data?.pages.flatMap((page) => page.items) ?? [];

  return (
    <ModalShell
      title={`Results of ${query.query}${query.pack ? ` in pack ${query.pack}` : ''}`}
      titleId="schedule-results-title"
      onClose={onClose}
      panelClassName="max-w-5xl"
      bodyClassName="max-h-[75vh] space-y-3 overflow-y-auto"
    >
      {data && items.length === 0 && (
        <p className="text-sm text-[color:var(--text-2)]">The database has no results in this period any more.</p>
      )}
      {items.length > 0 && (
        <ul className="divide-y divide-[color:var(--border)] rounded-md border border-[color:var(--border)] text-xs">
          {items.map((item) => (
            <ResultItem key={item.id} env={env} item={item} />
          ))}
        </ul>
      )}
      {error && (
        <p role="alert" className="text-sm text-[color:var(--danger)]">
          {error.message}
        </p>
      )}
      {isFetching && <p className="text-xs text-[color:var(--text-3)]">Loading results…</p>}
      {hasNextPage && !isFetching && (
        <button type="button" onClick={() => void fetchNextPage()} className={buttonClasses({ variant: 'ghost', size: 'sm' })}>
          Load older results
        </button>
      )}
    </ModalShell>
  );
}

function ResultItem({ env, item }: { env: string; item: ScheduledQueryResult }) {
  const columns = [...new Set(item.rows.flatMap((row) => Object.keys(row)))];
  return (
    <li className="space-y-2 px-3 py-2 text-[color:var(--text-2)]">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        {item.hostname ? (
          <Link
            to="/_app/env/$env/nodes/$uuid"
            params={{ env, uuid: item.uuid }}
            className="font-medium text-[color:var(--text-link)] hover:underline"
          >
            {item.hostname}
          </Link>
        ) : (
          <span className="break-all font-mono-tabular">{item.uuid}</span>
        )}
        <span>{ACTIONS[item.action] ?? item.action}</span>
        <span className="text-[color:var(--text-3)]">{formatAbsolute(item.created_at)}</span>
        {item.total_rows > item.rows.length && (
          <span className="text-[color:var(--text-3)]">
            First {item.rows.length} of {item.total_rows} rows
          </span>
        )}
      </div>
      {item.rows.length === 0 ? (
        <p className="text-[color:var(--text-3)]">No rows</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="text-left font-mono-tabular">
            <thead className="text-[color:var(--text-3)]">
              <tr>
                {columns.map((name) => (
                  <th key={name} scope="col" className="whitespace-nowrap py-1 pr-4 font-normal">{name}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {item.rows.map((row, i) => (
                <tr key={i} className="align-top">
                  {columns.map((name) => (
                    <td key={name} className="max-w-[40ch] break-words py-0.5 pr-4">{cell(row[name])}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </li>
  );
}
