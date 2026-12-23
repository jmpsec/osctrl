import { lazy, Suspense, useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { EmptyState } from '$/components/data/EmptyState';
import { Skeleton } from '$/components/data/Skeleton';
import { useLocale } from '$/i18n/useLocale';
import { cn } from '$/lib/cn';
import {
  buildProcessTree,
  expandableProcesses,
  INITIAL_ROWS,
  initialExpansion,
  visibleProcesses,
  type ProcessHost,
} from './process-tree';
import { ProcessTreeList } from './ProcessTreeList';

// ECharts stays out of the query page until a tree is opened.
const ProcessTreeChart = lazy(() => import('./ProcessTreeChart'));

const BUTTON = cn(
  'px-3 py-1 text-xs font-medium rounded-md border border-[color:var(--border)]',
  'text-[color:var(--text-2)] hover:text-[color:var(--text-1)] hover:bg-[color:var(--bg-3)]',
  'transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]',
);

export interface ProcessTreePanelProps {
  /** From collectProcessHosts, for the results page on screen. Memoize it. */
  hosts: ProcessHost[];
  /** Node uuid to hostname. The uuid is shown for a host it lacks. */
  hostnames: ReadonlyMap<string, string>;
  page: number;
  totalPages: number;
  isLoading: boolean;
  error: unknown;
}

/** One host's processes from the loaded results, as a diagram or a list. */
export function ProcessTreePanel({
  hosts,
  hostnames,
  page,
  totalPages,
  isLoading,
  error,
}: ProcessTreePanelProps) {
  const { t } = useTranslation();
  const { formatNumber, formatDateTime } = useLocale();
  const selectId = useId();
  const [chosenView, setView] = useState<'diagram' | 'list' | null>(null);
  const [chosenUuid, setChosenUuid] = useState<string | null>(null);
  // What the user opened, kept by pid so a refresh does not undo it.
  const [opened, setOpened] = useState<{ uuid: string; pids: ReadonlySet<number> } | null>(null);

  const host = hosts.find(({ uuid }) => uuid === chosenUuid) ?? hosts[0];
  const rows = host?.rows;
  const tree = useMemo(() => buildProcessTree(rows ?? []), [rows]);
  const initial = useMemo(() => initialExpansion(tree), [tree]);
  // A real host can have hundreds of processes directly under its first one. That
  // reads as a list, not as a diagram, so start there unless the user chose.
  const crowded = useMemo(() => visibleProcesses(tree, initial).length > INITIAL_ROWS, [tree, initial]);
  const view = chosenView ?? (crowded ? 'list' : 'diagram');
  const expanded = opened && opened.uuid === host?.uuid ? opened.pids : initial;

  const partial = totalPages > 1 && (
    <p>
      {t('charts.processTree.pageOnly', {
        page: formatNumber(page),
        pages: formatNumber(totalPages),
      })}
    </p>
  );

  if (isLoading) {
    return (
      <div role="status" aria-label={t('charts.processTree.loading')} className="p-6">
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }
  if (error) {
    return (
      <div role="alert">
        <EmptyState
          title={t('charts.processTree.loadError')}
          description={error instanceof Error ? error.message : undefined}
        />
      </div>
    );
  }
  if (!host || tree.byPid.size === 0) {
    return (
      <EmptyState
        title={t('charts.processTree.empty')}
        description={totalPages > 1 ? t('charts.processTree.emptyPage') : undefined}
      />
    );
  }

  const nameOf = (uuid: string) => hostnames.get(uuid) || uuid;
  const hostLabel = nameOf(host.uuid);
  const setExpanded = (pids: ReadonlySet<number>) => setOpened({ uuid: host.uuid, pids });
  const toggle = (pid: number) => {
    const next = new Set(expanded);
    if (!next.delete(pid)) next.add(pid);
    setExpanded(next);
  };
  const viewProps = { tree, expanded, host: hostLabel, onToggle: toggle };
  const created = new Date(host.createdAt);

  const notes = [
    host.olderResults > 0
      && t('charts.processTree.olderResults', { n: formatNumber(host.olderResults) }),
    tree.missingParents > 0
      && t('charts.processTree.missingParents', { n: formatNumber(tree.missingParents) }),
    tree.cycles > 0 && t('charts.processTree.cycles', { n: formatNumber(tree.cycles) }),
    tree.duplicateRows > 0
      && t('charts.processTree.duplicateRows', { n: formatNumber(tree.duplicateRows) }),
    tree.skippedRows > 0
      && t('charts.processTree.skippedRows', { n: formatNumber(tree.skippedRows) }),
  ].filter((note) => note !== false);

  return (
    // Fills the results area, so the tree scrolls in one box, not two.
    <section aria-label={t('charts.processTree.title')} className="flex h-full min-h-96 flex-col gap-3 px-6 py-4">
      <div className="flex shrink-0 flex-wrap items-center gap-2 text-xs text-[color:var(--text-2)]">
        {hosts.length > 1 ? (
          <>
            <label htmlFor={selectId}>{t('charts.processTree.host')}</label>
            <select
              id={selectId}
              value={host.uuid}
              onChange={(event) => setChosenUuid(event.target.value)}
              className="h-8 max-w-64 rounded-md border border-[color:var(--border)] bg-[color:var(--bg-1)] px-2 text-sm text-[color:var(--text-1)]"
            >
              {hosts.map(({ uuid }) => (
                <option key={uuid} value={uuid}>{nameOf(uuid)}</option>
              ))}
            </select>
          </>
        ) : (
          <strong className="break-all text-sm text-[color:var(--text-1)]">{hostLabel}</strong>
        )}
        <span className="tabular-nums">
          {t('charts.processTree.total', { n: formatNumber(tree.byPid.size) })}
        </span>
        {!Number.isNaN(created.getTime()) && (
          <span>
            {t('charts.processTree.received', {
              time: formatDateTime(created, { dateStyle: 'medium', timeStyle: 'short' }),
            })}
          </span>
        )}
        <div className="ms-auto flex flex-wrap items-center gap-2">
          <button type="button" className={BUTTON} onClick={() => setExpanded(expandableProcesses(tree))}>
            {t('charts.processTree.expandAll')}
          </button>
          <button type="button" className={BUTTON} onClick={() => setExpanded(new Set())}>
            {t('charts.processTree.collapseAll')}
          </button>
          <div role="group" aria-label={t('charts.processTree.view')} className="flex gap-1">
            {(['diagram', 'list'] as const).map((option) => (
              <button
                key={option}
                type="button"
                aria-pressed={view === option}
                onClick={() => setView(option)}
                className={cn(BUTTON, view === option && 'bg-[color:var(--bg-3)] text-[color:var(--text-1)]')}
              >
                {option === 'diagram' ? t('charts.processTree.diagram') : t('charts.processTree.list')}
              </button>
            ))}
          </div>
        </div>
      </div>

      {(partial || notes.length > 0) && (
        <div className="shrink-0 space-y-1 text-xs text-[color:var(--text-2)]">
          {partial}
          {notes.map((note) => <p key={note}>{note}</p>)}
        </div>
      )}

      {/* Keyed by host, so scroll position and focus start fresh. */}
      {view === 'list' ? (
        <ProcessTreeList key={host.uuid} {...viewProps} />
      ) : (
        <Suspense fallback={<Skeleton className="h-64 w-full" />}>
          <ProcessTreeChart key={host.uuid} {...viewProps} />
        </Suspense>
      )}
    </section>
  );
}
