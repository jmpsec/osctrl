import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Save } from 'lucide-react';
import { getAutoArchive, setAutoArchive, type AutoArchive } from '$/api/environments';
import { buttonClasses } from '$/components/atoms/Button';

const DEFAULT_DAYS = 90;

function effect({ days, stale_nodes: stale, paused }: AutoArchive, unsaved: boolean) {
  const nodes = stale === 1 ? '1 node' : `${stale} nodes`;
  if (days === 0) return '';
  if (paused) return `Paused: ${nodes} ${stale === 1 ? 'is' : 'are'} due, but no node of this environment checked in during the last day.`;
  if (unsaved) return `Saving this archives ${stale === 0 ? 'no nodes for now' : `${nodes} within the hour`}.`;
  return stale === 0 ? 'No nodes are due.' : `${nodes} will be archived within the hour.`;
}

/** Shown to environment admins only: the API refuses everyone else. */
export function AutoArchiveSetting({ env }: { env: string }) {
  const qc = useQueryClient();
  const query = useQuery({ queryKey: ['auto-archive', env], queryFn: () => getAutoArchive(env), staleTime: 0 });
  const [draft, setDraft] = useState<{ on: boolean; days: string } | null>(null);
  const saved = query.data;
  const value = draft ?? { on: !!saved?.days, days: String(saved?.days || DEFAULT_DAYS) };
  const days = value.on ? Number(value.days) : 0;
  const valid = !value.on || (Number.isInteger(days) && days >= 7 && days <= 3650);
  const dirty = !!saved && days !== saved.days;
  const preview = useQuery({
    queryKey: ['auto-archive', env, days],
    queryFn: () => getAutoArchive(env, days),
    enabled: dirty && valid && value.on,
    staleTime: 0,
  });
  const mutation = useMutation({
    mutationFn: () => setAutoArchive(env, days),
    onSuccess: (data) => {
      qc.setQueryData(['auto-archive', env], data);
      setDraft(null);
    },
  });
  const shown = dirty ? (valid && value.on ? preview.data : undefined) : saved;
  const error = mutation.error ?? query.error ?? (dirty ? preview.error : null);
  const edit = (next: typeof value) => { setDraft(next); mutation.reset(); };

  return (
    <section aria-labelledby="auto-archive-heading" className="border-t border-[color:var(--border)] py-4 space-y-3 text-xs">
      <h2 id="auto-archive-heading" className="font-display text-sm font-semibold text-[color:var(--text-1)]">
        Auto-archive
      </h2>
      <p className="text-[color:var(--text-3)]">
        An archived node is removed from osctrl. If it comes back, it enrolls again and gets its tags and history back.
      </p>
      {query.isPending && <p role="status" className="text-[color:var(--text-3)]">Loading auto-archive...</p>}
      {saved && (
        <form className="flex flex-wrap items-center gap-4" onSubmit={(event) => {
          event.preventDefault();
          mutation.mutate();
        }}>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={value.on} disabled={mutation.isPending}
              onChange={(event) => edit({ ...value, on: event.target.checked })} />
            Archive nodes that stop checking in
          </label>
          <label className="flex items-center gap-2">
            Days without a check-in
            <input type="number" min={7} max={3650} step={1} required value={value.days}
              disabled={!value.on || mutation.isPending}
              onChange={(event) => edit({ ...value, days: event.target.value })}
              className="w-28 rounded border border-[color:var(--border)] bg-[color:var(--bg-3)] px-2 py-1.5 tabular-nums disabled:opacity-50" />
          </label>
          <button type="submit" aria-label="Save auto-archive"
            disabled={!dirty || !valid || (value.on && !preview.data) || mutation.isPending}
            className={buttonClasses({ variant: 'primary' })}>
            <Save className="h-3.5 w-3.5" aria-hidden="true" />
            {mutation.isPending ? 'Saving...' : 'Save'}
          </button>
        </form>
      )}
      <p role="status" className="text-[color:var(--text-2)]">{shown && effect(shown, dirty)}</p>
      {error && <p role="alert" className="text-[color:var(--danger)]">{error.message}</p>}
    </section>
  );
}
