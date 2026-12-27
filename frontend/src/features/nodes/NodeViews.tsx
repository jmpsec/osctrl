import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { BookmarkPlus, Trash2 } from 'lucide-react';
import { deleteNodeView, listNodeViews, saveNodeView, type NodeView, type NodeViewFilters } from '$/api/nodes';
import { buttonClasses } from '$/components/atoms/Button';
import { ModalShell } from '$/components/feedback/ModalShell';

/** The filters as the page reads them, to tell whether two sets show the same list. */
function identity(f: NodeViewFilters): string {
  return JSON.stringify([
    f.status ?? 'all', f.q ?? '', f.sort ?? 'lastseen', f.dir ?? 'desc', f.platform ?? '', f.drifted === true, f.page_size ?? 50,
  ]);
}

/** Picks, saves and deletes named sets of the node list's filters. */
export function NodeViews({ env, filters, canShare, onApply }: {
  env: string;
  filters: NodeViewFilters;
  /** Environment admins manage the shared views; the API refuses everyone else. */
  canShare: boolean;
  onApply: (filters: NodeViewFilters) => void;
}) {
  const qc = useQueryClient();
  const queryKey = ['node-views', env];
  const { data: views = [], error } = useQuery({ queryKey, queryFn: () => listNodeViews(env), staleTime: 60_000 });
  // The view last chosen: saving changed filters offers to update it.
  const [lastId, setLastId] = useState<number>();
  const [saving, setSaving] = useState(false);
  const refresh = () => qc.invalidateQueries({ queryKey });
  const remove = useMutation({ mutationFn: (view: NodeView) => deleteNodeView(env, view.id), onSuccess: refresh });

  const matching = views.filter((view) => identity(view.filters) === identity(filters));
  const active = matching.find((view) => view.id === lastId) ?? matching[0];
  const problem = remove.error ?? error;
  const group = (label: string, shared: boolean) => {
    const members = views.filter((view) => view.shared === shared);
    return members.length > 0 && (
      <optgroup label={label}>
        {members.map((view) => <option key={view.id} value={view.id}>{view.name}</option>)}
      </optgroup>
    );
  };

  return (
    <div className="flex items-center gap-1">
      <select
        aria-label="Saved view"
        value={active?.id ?? ''}
        onChange={(event) => {
          const view = views.find((v) => v.id === Number(event.target.value));
          setLastId(view?.id);
          remove.reset();
          onApply(view?.filters ?? {});
        }}
        className="max-w-48 text-xs px-2 py-1.5 rounded-md border border-[color:var(--border)] bg-[color:var(--bg-3)] text-[color:var(--text-2)] focus:outline focus:outline-2 focus:outline-[color:var(--signal)]"
      >
        <option value="">No view</option>
        {group('Shared', true)}
        {group('Mine', false)}
      </select>
      <button type="button" aria-label="Save view" title="Save view" onClick={() => setSaving(true)}
        className={buttonClasses({ variant: 'ghost' })}>
        <BookmarkPlus className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
      {active && (!active.shared || canShare) && (
        <button type="button" aria-label="Delete view" title="Delete view" disabled={remove.isPending}
          onClick={() => {
            if (window.confirm(`Delete the view "${active.name}"${active.shared ? ' for everyone' : ''}?`)) remove.mutate(active);
          }}
          className={buttonClasses({ variant: 'ghost' })}>
          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      )}
      {problem && <span role="alert" className="text-xs text-[color:var(--danger)]">Views: {problem.message}</span>}
      {saving && (
        <SaveViewModal
          env={env}
          filters={filters}
          canShare={canShare}
          views={views}
          initial={views.find((view) => view.id === lastId && (canShare || !view.shared))}
          onClose={() => setSaving(false)}
          onSaved={(view) => {
            setLastId(view.id);
            setSaving(false);
            void refresh();
          }}
        />
      )}
    </div>
  );
}

function SaveViewModal({ env, filters, canShare, views, initial, onClose, onSaved }: {
  env: string;
  filters: NodeViewFilters;
  canShare: boolean;
  views: NodeView[];
  initial?: NodeView;
  onClose: () => void;
  onSaved: (view: NodeView) => void;
}) {
  const [name, setName] = useState(initial?.name ?? '');
  const [shared, setShared] = useState(initial?.shared ?? false);
  const save = useMutation({ mutationFn: () => saveNodeView(env, { name: name.trim(), shared, filters }), onSuccess: onSaved });
  const replaces = views.some((view) => view.shared === shared && view.name === name.trim());

  return (
    <ModalShell title="Save view" titleId="node-view-modal-title" onClose={onClose} panelClassName="max-w-md">
      <form className="space-y-4 text-sm" onSubmit={(event) => { event.preventDefault(); save.mutate(); }}>
        <p className="text-xs text-[color:var(--text-3)]">Keeps the current filters, search, sort order and page size.</p>
        <label className="block text-xs font-semibold text-[color:var(--text-2)]">
          Name
          <input type="text" required maxLength={100} value={name} onChange={(event) => setName(event.target.value)}
            className="mt-1 w-full px-3 py-2 text-sm font-normal rounded-md border border-[color:var(--border)] bg-[color:var(--bg-3)] text-[color:var(--text-1)] focus:outline focus:outline-2 focus:outline-[color:var(--signal)]" />
        </label>
        {canShare && (
          <label className="flex items-center gap-2 text-xs">
            <input type="checkbox" checked={shared} onChange={(event) => setShared(event.target.checked)} />
            Share with everyone who can see this environment
          </label>
        )}
        {replaces && (
          <p role="status" className="text-xs text-[color:var(--text-2)]">
            This replaces {shared ? 'the shared' : 'your'} view with that name.
          </p>
        )}
        {save.error && <p role="alert" className="text-xs text-[color:var(--danger)]">{save.error.message}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} className={buttonClasses({ variant: 'ghost' })}>Cancel</button>
          <button type="submit" disabled={!name.trim() || save.isPending} className={buttonClasses({ variant: 'primary' })}>
            {save.isPending ? 'Saving...' : 'Save'}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}
