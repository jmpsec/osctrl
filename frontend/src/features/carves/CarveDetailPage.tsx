import { resourceRefetchInterval, useResourceUpdates } from '$/lib/live-updates';
import { useParams, useNavigate, Link } from '@tanstack/react-router';
import { useTranslation } from 'react-i18next';
import { usePageTitle } from '$/lib/usePageTitle';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { getCarve, getCarveArchiveUrl, actOnCarve } from '$/api/carves';
import { listNodes } from '$/api/nodes';
import { AuthError } from '$/api/client';
import type { CarveDetail, CarveFile } from '$/api/types';
import { formatRelative } from '$/lib/time';
import { cn } from '$/lib/cn';
import { EmptyState } from '$/components/data/EmptyState';
import { StatusBadge as SharedStatusBadge } from '$/components/data/StatusBadge';

function formatStatusLabel(status?: string): string {
  const normalized = (status || 'Unknown').replaceAll('_', ' ').toLowerCase();
  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}

function StatusBadge({ status }: { status: string }) {
  const normalized = status.toUpperCase();
  const variant =
    normalized === 'COMPLETED'
      ? 'success'
      : normalized === 'IN PROGRESS'
        ? 'info'
        : normalized === 'SCHEDULED' || normalized === 'QUERIED'
          ? 'warning'
          : 'dim';
  const inProgress = normalized === 'IN PROGRESS' || normalized === 'SCHEDULED' || normalized === 'QUERIED';
  return <SharedStatusBadge variant={variant} label={formatStatusLabel(status)} live={inProgress} />;
}

// Overall carve lifecycle badge for the header — mirrors the status column
// of the carves list (colors and spinner) so both surfaces read the same.
export function CarveStatusBadge({ status }: { status?: string }) {
  const normalized = (status || '').toUpperCase();
  const { variant, label, live } = (() => {
    switch (normalized) {
      case 'PENDING':
        return { variant: 'warning' as const, label: 'Pending', live: true };
      case 'COMPLETED':
        return { variant: 'success' as const, label: 'Completed', live: false };
      case 'EXPIRED':
        return { variant: 'warning' as const, label: 'Expired', live: false };
      case 'DELETED':
        return { variant: 'danger' as const, label: 'Deleted', live: false };
      case 'ACTIVE':
        return { variant: 'info' as const, label: 'Active', live: true };
      default:
        return { variant: 'dim' as const, label: formatStatusLabel(status), live: false };
    }
  })();
  return <SharedStatusBadge variant={variant} label={label} live={live} />;
}

function formatBytes(n: number): string {
  if (!n) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log10(n) / 3));
  const value = n / Math.pow(1000, i);
  return `${value.toFixed(value >= 10 || i === 0 ? 0 : 1)} ${units[i]}`;
}

function hasRealTimestamp(value?: string): boolean {
  return typeof value === 'string' && value.length > 0 && !value.startsWith('0001-01-01');
}

function carveRefetchInterval(live: boolean, detail?: CarveDetail) {
  const query = detail?.query;
  if (!query) return resourceRefetchInterval(live);
  const status = (query.carve_status || '').toUpperCase();
  return resourceRefetchInterval(live, {
    active: query.active || status === 'PENDING' || status === 'ACTIVE',
    completed: query.completed || status === 'COMPLETED',
    expired: query.expired || status === 'EXPIRED',
    deleted: query.deleted || status === 'DELETED',
  });
}

export function CarveDetailPage() {
  const carvesLive = useResourceUpdates('carves');
  const { t } = useTranslation();
  usePageTitle(t('pageTitle.carve'));
  const { env, name } = useParams({ from: '/_app/env/$env/carves/$name' });
  const navigate = useNavigate({ from: '/_app/env/$env/carves/$name' });

  const { data, isLoading, isFetching, isError, error, refetch } = useQuery({
    queryKey: ['carve', env, name],
    queryFn: () => getCarve(env, name),
    staleTime: 15_000,
    refetchInterval: ({ state }) => carveRefetchInterval(carvesLive, state.data),
  });
  const qc = useQueryClient();
  const completeMutation = useMutation({
    mutationFn: () => actOnCarve(env, name, 'complete'),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['carve', env, name] });
      void qc.invalidateQueries({ queryKey: ['carves', env] });
    },
  });

  // Nodes lookup so the carve file rows can render hostname → link to the
  // node detail page, matching the legacy admin's behaviour where the
  // node column was a hyperlink. Same shape as QueryDetailPage uses.
  const { data: nodesData } = useQuery({
    queryKey: ['carve-nodes-lookup', env],
    queryFn: () => listNodes({ env, pageSize: 500 }),
    staleTime: 60_000,
  });
  const uuidToHostname = new Map<string, string>();
  for (const n of nodesData?.items ?? []) {
    uuidToHostname.set(n.uuid, n.hostname || n.localname || n.uuid);
  }

  if (isError && error instanceof AuthError) {
    void navigate({ to: '/login' });
    return null;
  }

  const query = data?.query;
  const files: CarveFile[] = data?.files ?? [];
  const completedFiles = files.filter((f) => (f.status || '').toUpperCase() === 'COMPLETED');
  const archivableFiles = files.filter(
    (f) => f.archived || (f.status || '').toUpperCase() === 'COMPLETED',
  );

  return (
    <div className="flex flex-col h-full min-h-0 overflow-auto">
      <div className="px-6 py-4 border-b border-[color:var(--border)]">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div>
            <h1 className="font-display text-lg font-semibold text-[color:var(--text-1)] flex items-center gap-2">
              <span>{name}</span>
              {query?.carve_status && <CarveStatusBadge status={query.carve_status} />}
            </h1>
            <p className="text-sm text-[color:var(--text-2)] mt-0.5">
              <Link
                to="/_app/env/$env/carves"
                params={{ env }}
                className="text-[color:var(--text-link)] hover:underline"
              >
                ← Back to carves
              </Link>
            </p>
          </div>
          {query && (
            <dl className="flex items-center gap-4 text-xs text-[color:var(--text-2)] tnum">
              <div>
                <dt className="text-xs uppercase tracking-wide text-[color:var(--text-3)]">{query.path ? 'Path' : 'Query'}</dt>
                <dd className="font-mono-tabular max-w-md truncate" title={query.path || query.query}>
                  {query.path || query.query}
                </dd>
              </div>
              <div>
                <dt className="text-xs uppercase tracking-wide text-[color:var(--text-3)]">Creator</dt>
                <dd>{query.creator}</dd>
              </div>
              <div>
                <dt className="text-xs uppercase tracking-wide text-[color:var(--text-3)]">Progress</dt>
                <dd>
                  {query.executions + query.errors}/{query.expected || '—'}
                </dd>
              </div>
              <div>
                <dt className="text-xs uppercase tracking-wide text-[color:var(--text-3)]">Created</dt>
                <dd title={query.created_at}>{formatRelative(query.created_at)}</dd>
              </div>
              <div>
                <dt className="text-xs uppercase tracking-wide text-[color:var(--text-3)]">Expires</dt>
                <dd title={hasRealTimestamp(query.expiration) ? query.expiration : 'no expiration'}>
                  {hasRealTimestamp(query.expiration) ? formatRelative(query.expiration) : 'never'}
                </dd>
              </div>
            </dl>
          )}
        </div>

        {query && !query.completed && !query.deleted && (
          <div className="mt-3 flex items-center gap-2">
            <button
              type="button"
              onClick={() => completeMutation.mutate()}
              disabled={completeMutation.isPending}
              className={cn(
                'px-3 py-1.5 text-xs font-medium rounded-md',
                'bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)]',
                'transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]',
                'disabled:opacity-50 disabled:cursor-not-allowed',
              )}
              aria-label="Complete carve"
            >
              {completeMutation.isPending ? 'Completing…' : 'Complete carve'}
            </button>
          </div>
        )}

        {query && query.targets !== undefined && (
          <div className="mt-3">
            <div className="text-xs uppercase tracking-[0.12em] text-[color:var(--text-3)] mb-1">
              Targets
            </div>
            {query.targets.length === 0 ? (
              <div className="text-xs text-[color:var(--text-3)] italic">
                No targets recorded.
              </div>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {query.targets.map((t, i) => (
                  <span
                    key={`${t.type}-${t.value}-${i}`}
                    className={cn(
                      'inline-flex items-center gap-1 px-2 py-0.5 rounded-md',
                      'text-xs font-medium',
                      'border border-[color:var(--border)] bg-[color:var(--bg-3)]',
                      'text-[color:var(--text-2)]',
                    )}
                  >
                    <span className="text-[color:var(--text-3)]">{t.type}:</span>
                    <span className="text-[color:var(--text-1)] font-semibold">{t.value}</span>
                  </span>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      <div className="px-6 py-4 flex-1 min-h-0 overflow-auto">
        <div className="flex items-center gap-3 mb-3">
          <h2 className="text-sm font-semibold text-[color:var(--text-1)]">
            Carved files ({files.length})
            {completedFiles.length > 0 && (
              <span className="ml-2 text-xs text-[color:var(--text-3)] font-normal">
                · {completedFiles.length} completed
              </span>
            )}
          </h2>
          <div className="ml-auto flex items-center gap-2">
            {/* Refresh button mirrors the query detail page. Reloads the
            carve, its carved files, the carves list, and the node lookup so
            an operator watching blocks land can pull the latest state now. */}
            <button
              type="button"
              onClick={() => {
                void qc.invalidateQueries({ queryKey: ["carve", env, name] });
                void qc.invalidateQueries({ queryKey: ["carves", env] });
                void qc.invalidateQueries({ queryKey: ["carve-nodes-lookup", env] });
              }}
              disabled={isFetching}
              className={cn(
                'px-3 py-1 text-xs font-medium rounded-md',
                'border border-[color:var(--border)] text-[color:var(--text-2)]',
                'hover:text-[color:var(--text-1)] hover:bg-[color:var(--bg-3)] transition-colors',
                'focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]',
                'disabled:opacity-50 disabled:cursor-not-allowed',
              )}
              aria-label="Refresh carved files"
              title="Refresh now"
            >
              Refresh
            </button>
            {isFetching && !isLoading && (
              <span
                aria-live="polite"
                className="text-xs text-[color:var(--text-3)]"
              >
                refreshing…
              </span>
            )}
          </div>
        </div>

        {/* Summary band — aggregate carve/block/size/file counts so an
           operator can take in the carve's state at a glance without
           summing the table rows. Skipped while loading or on error. */}
        {!isLoading && !isError && query && (
          <CarveSummary files={files} archivableCount={archivableFiles.length} />
        )}

        {isLoading && (
          <p className="text-xs text-[color:var(--text-3)]">Loading…</p>
        )}

        {isError && !isLoading && (
          <EmptyState
            icon={
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                <circle cx="12" cy="12" r="10" />
                <path d="M12 8v4M12 16h.01" />
              </svg>
            }
            title={error instanceof Error ? error.message : 'Failed to load carve'}
            action={
              <button
                type="button"
                onClick={() => void refetch()}
                className="px-3 py-1.5 text-xs font-medium rounded bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)] transition-colors"
              >
                Retry
              </button>
            }
          />
        )}

        {!isLoading && !isError && files.length === 0 && (
          <EmptyState
            icon={
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                <path d="M21 11.5a8.38 8.38 0 01-.9 3.8 8.5 8.5 0 01-7.6 4.7 8.38 8.38 0 01-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 01-.9-3.8 8.5 8.5 0 014.7-7.6 8.38 8.38 0 013.8-.9h.5a8.48 8.48 0 018 8v.5z" />
              </svg>
            }
            title={
              (query?.carve_status ? query.carve_status === 'COMPLETED' : query?.completed)
                ? 'No files were carved.'
                : 'No carved files yet — waiting for nodes to check in.'
            }
          />
        )}

        {!isLoading && !isError && files.length > 0 && (
          <div className="overflow-x-auto rounded-md border border-[color:var(--border)]">
          <table className="w-full text-sm border-collapse min-w-[820px]">
            <thead>
              <tr className="border-b border-[color:var(--border)] bg-[color:var(--bg-0)]">
                <th scope="col" className="px-3 py-2 text-left text-xs font-medium text-[color:var(--text-2)] uppercase tracking-wide whitespace-nowrap">Node</th>
                <th scope="col" className="px-3 py-2 text-left text-xs font-medium text-[color:var(--text-2)] uppercase tracking-wide whitespace-nowrap">Path</th>
                <th scope="col" className="px-3 py-2 text-left text-xs font-medium text-[color:var(--text-2)] uppercase tracking-wide whitespace-nowrap">Status</th>
                <th scope="col" className="px-3 py-2 text-right text-xs font-medium text-[color:var(--text-2)] uppercase tracking-wide whitespace-nowrap">Size</th>
                <th scope="col" className="px-3 py-2 text-right text-xs font-medium text-[color:var(--text-2)] uppercase tracking-wide whitespace-nowrap">Blocks</th>
                <th scope="col" className="px-3 py-2 text-right text-xs font-medium text-[color:var(--text-2)] uppercase tracking-wide whitespace-nowrap">Completed</th>
                <th scope="col" className="px-3 py-2 text-left text-xs font-medium text-[color:var(--text-2)] uppercase tracking-wide whitespace-nowrap">Archived</th>
                <th scope="col" className="px-3 py-2 text-right text-xs font-medium text-[color:var(--text-2)] uppercase tracking-wide whitespace-nowrap">Download</th>
              </tr>
            </thead>
            <tbody>
              {files.map((f) => {
                const canDownload = f.archived || (f.status || '').toUpperCase() === 'COMPLETED';
                return (
                  <tr
                    key={f.carve_id || f.session_id}
                    className="border-b border-[color:var(--border)] hover:bg-[color:var(--bg-3)] transition-colors"
                  >
                    <td className="px-3 py-2 font-mono-tabular text-xs whitespace-nowrap">
                      <Link
                        to="/_app/env/$env/nodes/$uuid"
                        params={{ env, uuid: f.uuid }}
                        className="text-[color:var(--signal)] hover:underline"
                        title={f.uuid}
                      >
                        {uuidToHostname.get(f.uuid) ?? `${f.uuid.slice(0, 12)}…`}
                      </Link>
                    </td>
                    <td className="px-3 py-2 font-mono-tabular text-xs text-[color:var(--text-2)] max-w-[220px] truncate" title={f.path || '—'}>
                      {f.path || '—'}
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap">
                      <StatusBadge status={f.status} />
                    </td>
                    <td className="px-3 py-2 text-xs tnum text-[color:var(--text-2)] text-right whitespace-nowrap" title={`${f.carve_size} B`}>
                      {formatBytes(f.carve_size)}
                    </td>
                    <td className="px-3 py-2 text-xs tnum text-[color:var(--text-2)] text-right whitespace-nowrap">
                      {f.completed_blocks}/{f.total_blocks}
                    </td>
                    <td className="px-3 py-2 text-xs tnum text-[color:var(--text-2)] text-right whitespace-nowrap">
                      {hasRealTimestamp(f.completed_at) ? (
                        <span title={f.completed_at}>{formatRelative(f.completed_at)}</span>
                      ) : (
                        <span>—</span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-xs whitespace-nowrap">
                      {f.archived ? (
                        <span className="px-1.5 py-0.5 rounded text-xs font-medium bg-[rgba(var(--info-r),var(--info-g),var(--info-b),0.12)] text-[color:var(--info)]">yes</span>
                      ) : (
                        <span className="text-[color:var(--text-3)]">no</span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-right whitespace-nowrap">
                      {canDownload ? (
                        <a
                          href={getCarveArchiveUrl(env, name, f.session_id)}
                          className={cn(
                            'px-2 py-1 text-xs font-medium rounded',
                            'text-[color:var(--text-link)] hover:underline',
                          )}
                        >
                          Download
                        </a>
                      ) : (
                        <span className="px-2 py-1 text-xs text-[color:var(--text-3)]">
                          —
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          </div>
        )}

        {files.length === 1 && archivableFiles.length === 1 && (
          <div className="mt-4">
            {/*
             * Bulk button: only when the carve has exactly one file (total)
             * AND that file is archivable. The session-less archive URL
             * relies on the server seeing exactly one file; when N>1 the
             * server returns 409 and the user must pick a row above.
             */}
            <a
              href={getCarveArchiveUrl(env, name)}
              className={cn(
                'inline-block px-3 py-1.5 text-xs font-medium rounded-md',
                'bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)] transition-colors',
              )}
            >
              Download archive
            </a>
          </div>
        )}
      </div>
    </div>
  );
}

// CarveSummary — compact aggregate strip above the carved-files table.
// Surfaces the total carve size, block progress, file count, and archived
// count so an operator can read the carve's state at a glance instead of
// scanning every row. Pure derived view — no fetching.
function CarveSummary({
  files,
  archivableCount,
}: {
  files: CarveFile[];
  archivableCount: number;
}) {
  let totalSize = 0;
  let totalBlocks = 0;
  let completedBlocks = 0;
  let maxBlockSize = 0;
  for (const f of files) {
    totalSize += f.carve_size || 0;
    totalBlocks += f.total_blocks || 0;
    completedBlocks += f.completed_blocks || 0;
    if ((f.block_size || 0) > maxBlockSize) maxBlockSize = f.block_size || 0;
  }
  const stats: { label: string; value: string; sub?: string }[] = [
    { label: 'Files', value: String(files.length), sub: `${archivableCount} archived` },
    { label: 'Total size', value: formatBytes(totalSize) },
    { label: 'Blocks', value: `${completedBlocks}/${totalBlocks}`, sub: totalBlocks > 0 ? `${Math.round((completedBlocks / totalBlocks) * 100)}%` : undefined },
    { label: 'Max block size', value: formatBytes(maxBlockSize) },
  ];
  return (
    <dl className="grid grid-cols-4 gap-px bg-[color:var(--border)] border border-[color:var(--border)] rounded-md overflow-hidden mb-3">
      {stats.map((st) => (
        <div key={st.label} className="bg-[color:var(--bg-1)] px-3 py-2">
          <dt className="text-xs uppercase tracking-wide text-[color:var(--text-3)]">{st.label}</dt>
          <dd className="text-sm tabular-nums text-[color:var(--text-1)] mt-0.5">
            {st.value}
            {st.sub && <span className="ml-1.5 text-xs text-[color:var(--text-3)] font-normal">{st.sub}</span>}
          </dd>
        </div>
      ))}
    </dl>
  );
}

export default CarveDetailPage;
