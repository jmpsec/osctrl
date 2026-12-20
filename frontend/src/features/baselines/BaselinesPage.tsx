import { useState } from 'react';
import { Link, useNavigate, useParams, useSearch } from '@tanstack/react-router';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Crosshair, Pencil, Plus, Trash2 } from 'lucide-react';
import {
  deleteBaseline,
  listBaselineNodes,
  listBaselines,
  type Baseline,
  type BaselineStatus,
} from '$/api/baselines';
import { listEnvTags } from '$/api/tags';
import { EmptyState } from '$/components/data/EmptyState';
import { FilterChip } from '$/components/data/FilterChip';
import { Pagination } from '$/components/data/Pagination';
import { SkeletonRow } from '$/components/data/Skeleton';
import { formatRelative } from '$/lib/time';
import { usePageTitle } from '$/lib/usePageTitle';
import { BaselineFormModal } from './BaselineFormModal';
import { BaselineStatusBadge } from './BaselineStatusBadge';
import { describeDifference } from './baselineFormat';
import type { BaselinesSearch } from './search';
import { useBaselineAccess } from './useBaselineAccess';

const TH = 'px-4 py-2.5 text-start text-xs font-medium uppercase tracking-wide text-[color:var(--text-2)]';
const TD = 'px-4 py-2 text-xs';
const NODES_PAGE_SIZE = 50;
const SECTION = 'overflow-hidden rounded-lg border border-[color:var(--border)] bg-[color:var(--bg-1)]';
const BUTTON =
  'inline-flex items-center gap-1.5 rounded-md border border-[color:var(--border)] bg-[color:var(--bg-2)] px-2.5 py-1.5 text-xs text-[color:var(--text-1)] hover:border-[color:var(--border-strong)]';

const COLLECTION_WARNING: Record<string, string> = {
  missing: 'Query not in schedule',
  not_snapshot: 'Not a snapshot query',
};

export function BaselinesPage() {
  usePageTitle('Baselines');
  const { env } = useParams({ from: '/_app/env/$env/baselines' });
  const search = useSearch({ from: '/_app/env/$env/baselines' });
  const navigate = useNavigate({ from: '/_app/env/$env/baselines' });
  const access = useBaselineAccess(env);
  const ready = !access.loading && access.enabled && access.canRead;
  // The form: undefined = closed, null = new baseline.
  const [editing, setEditing] = useState<Baseline | null | undefined>(undefined);
  const qc = useQueryClient();

  const list = useQuery({
    queryKey: ['baselines', env],
    queryFn: () => listBaselines(env),
    enabled: ready,
    staleTime: 30_000,
  });
  const tags = useQuery({
    queryKey: ['env-tags', env],
    queryFn: () => listEnvTags(env),
    enabled: ready,
    staleTime: 60_000,
  });
  const remove = useMutation({
    mutationFn: (id: number) => deleteBaseline(env, id),
    onSuccess: (_d, id) => {
      if (search.baseline === id) select(undefined);
      void qc.invalidateQueries({ queryKey: ['baselines', env] });
    },
  });

  function updateSearch(patch: Partial<BaselinesSearch>) {
    void navigate({
      search: (prev: BaselinesSearch) => {
        const next: BaselinesSearch = { ...prev, ...patch };
        if (next.baseline === undefined) delete next.baseline;
        if (next.status === undefined) delete next.status;
        if (next.page === undefined || next.page <= 1) delete next.page;
        return next;
      },
    });
  }
  function select(id: number | undefined) {
    updateSearch({ baseline: id, status: undefined, page: undefined });
  }

  if (access.loading) {
    return <div className="mx-auto w-full max-w-7xl px-4 py-6"><SkeletonRow /></div>;
  }
  if (!access.enabled) {
    return (
      <div className="mx-auto w-full max-w-7xl px-4 py-6">
        <EmptyState icon={<Crosshair />} title="Baselines are not enabled"
          description="Start osctrl-api and osctrl-tls with --baseline-enabled to declare expected values per environment." />
      </div>
    );
  }
  if (!access.canRead) {
    return (
      <div className="mx-auto w-full max-w-7xl px-4 py-6">
        <EmptyState icon={<Crosshair />} title="No access to baselines"
          description="You need query or carve access in this environment to see baselines." />
      </div>
    );
  }

  const tagName = (id: number) => (id === 0 ? 'All nodes' : (tags.data?.find((t) => t.id === id)?.name ?? `tag ${id}`));
  const rows = list.data ?? [];
  const selected = rows.find((b) => b.id === search.baseline);

  return (
    <div className="mx-auto w-full max-w-7xl space-y-6 px-4 py-6 sm:px-6">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-display text-xl font-semibold text-[color:var(--text-1)]">
            <Crosshair className="h-5 w-5 text-[color:var(--text-3)]" aria-hidden="true" />
            Baselines
          </h1>
          <p className="mt-1 text-sm text-[color:var(--text-3)]">
            Expected values for a set of nodes, checked against the latest result of a scheduled snapshot query.
          </p>
        </div>
        {access.canManage && (
          <button type="button" className={BUTTON} onClick={() => setEditing(null)}>
            <Plus size={14} aria-hidden /> New baseline
          </button>
        )}
      </header>

      <section className={SECTION}>
        {list.isLoading ? (
          <div className="p-4"><SkeletonRow /></div>
        ) : list.error ? (
          <EmptyState icon={<Crosshair />} title="Could not load baselines"
            description={list.error instanceof Error ? list.error.message : undefined} />
        ) : rows.length === 0 ? (
          <EmptyState icon={<Crosshair />} title="No baselines yet"
            description="A baseline compares nodes with the result of the query osctrl:baseline:<category>, scheduled as a snapshot query."
            action={<Link to="/_app/env/$env/config" params={{ env }} className="text-xs text-[color:var(--text-link)]">Open the schedule</Link>} />
        ) : (
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b border-[color:var(--border)] bg-[color:var(--bg-0)]">
                <th scope="col" className={TH}>Name</th>
                <th scope="col" className={TH}>Applies to</th>
                <th scope="col" className={TH}>Category</th>
                <th scope="col" className={TH}>Nodes</th>
                {access.canManage && <th scope="col" className={TH}><span className="sr-only">Actions</span></th>}
              </tr>
            </thead>
            <tbody>
              {rows.map((b) => (
                <tr key={b.id} className={`border-b border-[color:var(--border)] align-top last:border-0${b.id === search.baseline ? ' bg-[color:var(--bg-2)]' : ''}`}>
                  <td className={TD}>
                    <button type="button" className="font-medium text-[color:var(--text-link)] hover:underline" onClick={() => select(b.id)}>
                      {b.name}
                    </button>
                    {!b.enabled && <span className="ms-2 text-[color:var(--text-3)]">Disabled</span>}
                  </td>
                  <td className={TD}>{tagName(b.tag_id)}</td>
                  <td className={TD}>
                    <span className="font-mono" title={b.query}>{b.category}</span>
                    {COLLECTION_WARNING[b.collection] && (
                      <Link to="/_app/env/$env/config" params={{ env }}
                        className="ms-2 rounded border border-[color:var(--warning)] px-1.5 py-px text-[10px] text-[color:var(--warning)]">
                        {COLLECTION_WARNING[b.collection]}
                      </Link>
                    )}
                  </td>
                  <td className={`${TD} tabular-nums`}>
                    <span className="me-3 text-[color:var(--success)]" title="Matches">{b.counts.baseline}</span>
                    <span className="me-3 text-[color:var(--danger)]" title="Drifted">{b.counts.drifted}</span>
                    <span className="text-[color:var(--text-3)]" title="Unknown">{b.counts.unknown}</span>
                  </td>
                  {access.canManage && (
                    <td className={`${TD} whitespace-nowrap text-end`}>
                      <button type="button" aria-label={`Edit ${b.name}`} className="me-2 text-[color:var(--text-2)] hover:text-[color:var(--text-1)]" onClick={() => setEditing(b)}>
                        <Pencil size={14} aria-hidden />
                      </button>
                      <button type="button" aria-label={`Delete ${b.name}`} className="text-[color:var(--text-2)] hover:text-[color:var(--danger)]"
                        onClick={() => {
                          if (confirm(`Delete baseline "${b.name}"? Its node statuses are removed.`)) remove.mutate(b.id);
                        }}>
                        <Trash2 size={14} aria-hidden />
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      {remove.error && (
        <p role="alert" className="text-xs text-[color:var(--danger)]">
          {remove.error instanceof Error ? remove.error.message : 'Delete failed'}
        </p>
      )}

      {search.baseline !== undefined && (
        <BaselineNodes env={env} id={search.baseline} name={selected?.name} status={search.status} page={search.page ?? 1}
          onStatus={(status) => updateSearch({ status, page: undefined })}
          onPage={(page) => updateSearch({ page })} />
      )}
      {editing !== undefined && <BaselineFormModal env={env} baseline={editing} onClose={() => setEditing(undefined)} />}
    </div>
  );
}

function BaselineNodes({ env, id, name, status, page, onStatus, onPage }: {
  env: string;
  id: number;
  name?: string;
  status?: BaselineStatus;
  page: number;
  onStatus: (s: BaselineStatus | undefined) => void;
  onPage: (p: number) => void;
}) {
  const nodes = useQuery({
    queryKey: ['baseline-nodes', env, id, status, page],
    queryFn: () => listBaselineNodes(env, id, { status, page, page_size: NODES_PAGE_SIZE }),
    staleTime: 30_000,
  });
  const filters: { label: string; value?: BaselineStatus }[] = [
    { label: 'All' },
    { label: 'Drifted', value: 'drifted' },
    { label: 'Unknown', value: 'unknown' },
    { label: 'Matches', value: 'baseline' },
  ];
  const items = nodes.data?.items ?? [];
  return (
    <section className="space-y-3">
      <h2 className="font-display text-base font-semibold text-[color:var(--text-1)]">{name ?? 'Baseline'}: nodes</h2>
      <div className="flex flex-wrap items-center gap-2">
        {filters.map((f) => (
          <FilterChip key={f.label} label={f.label} selected={status === f.value} onClick={() => onStatus(f.value)} />
        ))}
      </div>
      <div className={SECTION}>
        {nodes.isLoading ? (
          <div className="p-4"><SkeletonRow /></div>
        ) : nodes.error ? (
          <EmptyState title="Could not load nodes" description={nodes.error instanceof Error ? nodes.error.message : undefined} />
        ) : items.length === 0 ? (
          <EmptyState title="No nodes" description="No node in your scope has this status." />
        ) : (
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b border-[color:var(--border)] bg-[color:var(--bg-0)]">
                <th scope="col" className={TH}>Hostname</th>
                <th scope="col" className={TH}>Status</th>
                <th scope="col" className={TH}>Details</th>
                <th scope="col" className={TH}>Drifting since</th>
                <th scope="col" className={TH}>Collected</th>
              </tr>
            </thead>
            <tbody>
              {items.map((n) => (
                <tr key={n.node_id} className="border-b border-[color:var(--border)] align-top last:border-0">
                  <td className={TD}>
                    <Link to="/_app/env/$env/nodes/$uuid" params={{ env, uuid: n.uuid }} className="text-[color:var(--text-link)] hover:underline">
                      {n.hostname || n.uuid}
                    </Link>
                  </td>
                  <td className={TD}><BaselineStatusBadge status={n.status} /></td>
                  <td className={`${TD} font-mono`}>
                    {n.differences?.length ? n.differences.map(describeDifference).join('; ') : n.reason}
                  </td>
                  <td className={TD}>{n.drifted_since ? <span title={n.drifted_since}>{formatRelative(n.drifted_since)}</span> : '—'}</td>
                  <td className={TD}>{n.collected_at ? <span title={n.collected_at}>{formatRelative(n.collected_at)}</span> : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {nodes.data && nodes.data.total_pages > 1 && (
        <Pagination page={page} pageSize={NODES_PAGE_SIZE} totalItems={nodes.data.total_items}
          totalPages={nodes.data.total_pages} onPageChange={onPage} />
      )}
    </section>
  );
}
