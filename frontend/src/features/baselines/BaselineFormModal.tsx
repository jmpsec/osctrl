import { useState } from 'react';
import { Link } from '@tanstack/react-router';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, X } from 'lucide-react';
import {
  createBaseline,
  getNodeBaselineEvidence,
  updateBaseline,
  type Baseline,
  type BaselineRequest,
  type Expected,
} from '$/api/baselines';
import { ApiError } from '$/api/client';
import { listEnvTags } from '$/api/tags';
import { Button } from '$/components/atoms/Button';
import { ModalShell } from '$/components/feedback/ModalShell';
import { cn } from '$/lib/cn';
import { expectedFromRows, MAX_COLUMNS, MAX_VALUE_LEN, MAX_VALUES } from './baselineFormat';

const DEFAULT_MAX_AGE_MINUTES = 1440;

interface Row {
  column: string;
  values: string;
}

const toRows = (e: Expected): Row[] => {
  const rows = Object.entries(e).map(([column, values]) => ({ column, values: values.join('\n') }));
  return rows.length ? rows : [{ column: '', values: '' }];
};

const errorText = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback);

/** Create (baseline null) or edit one baseline. Never edits the schedule. */
export function BaselineFormModal({ env, baseline, onClose }: { env: string; baseline: Baseline | null; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState(baseline?.name ?? '');
  const [tagID, setTagID] = useState(baseline?.tag_id ?? 0);
  const [category, setCategory] = useState(baseline?.category ?? '');
  const [maxAge, setMaxAge] = useState(baseline?.max_age_minutes ?? DEFAULT_MAX_AGE_MINUTES);
  const [enabled, setEnabled] = useState(baseline?.enabled ?? true);
  const [rows, setRows] = useState<Row[]>(toRows(baseline?.expected ?? {}));
  const [nodeUUID, setNodeUUID] = useState('');
  const [fillMsg, setFillMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const tags = useQuery({ queryKey: ['env-tags', env], queryFn: () => listEnvTags(env), staleTime: 60_000 });

  const save = useMutation({
    mutationFn: (body: BaselineRequest) => (baseline ? updateBaseline(env, baseline.id, body) : createBaseline(env, body)),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['baselines', env] });
      void qc.invalidateQueries({ queryKey: ['baseline-nodes', env] });
      onClose();
    },
    onError: (e) => setErr(errorText(e, 'Save failed')),
  });

  const fill = useMutation({
    mutationFn: () => getNodeBaselineEvidence(env, nodeUUID.trim(), category.trim()),
    onSuccess: (ev) => {
      if (ev.oversized) {
        setFillMsg('That result is over 256 KiB and was not stored.');
        return;
      }
      const { expected, truncated } = expectedFromRows(ev.rows);
      if (Object.keys(expected).length === 0) {
        setFillMsg('That result has no values to copy.');
        return;
      }
      setRows(toRows(expected));
      setFillMsg(truncated ? `Some values were left out: empty values, values over ${MAX_VALUE_LEN} characters, or past the limits of ${MAX_COLUMNS} columns and ${MAX_VALUES} values. Review before saving.` : null);
    },
    onError: (e) =>
      setFillMsg(
        e instanceof ApiError && e.status === 404
          ? 'No stored result for this node and category. The query has to run on that node once.'
          : errorText(e, 'Could not read the node result'),
      ),
  });

  const submit = () => {
    setErr(null);
    if (!name.trim()) return setErr('Name is required');
    if (!category.trim()) return setErr('Category is required');
    const expected: Expected = {};
    for (const r of rows) {
      const values = r.values.split('\n').map((v) => v.trim()).filter(Boolean);
      if (!r.column.trim()) {
        if (values.length) return setErr('Every row with values needs a column name');
        continue;
      }
      expected[r.column.trim()] = values;
    }
    const body: BaselineRequest = { name: name.trim(), tag_id: tagID, category: category.trim(), expected, max_age_minutes: maxAge };
    if (baseline) body.enabled = enabled;
    save.mutate(body);
  };

  const setRow = (i: number, patch: Partial<Row>) => setRows((rs) => rs.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const input = cn(
    'w-full px-3 py-2 text-sm rounded-md border border-[color:var(--border)]',
    'bg-[color:var(--bg-3)] text-[color:var(--text-1)]',
    'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
  );
  const label = 'block text-xs font-semibold text-[color:var(--text-2)] mb-1';
  const help = 'mt-1 text-xs text-[color:var(--text-3)]';

  return (
    <ModalShell title={baseline ? `Edit ${baseline.name}` : 'New baseline'} titleId="baseline-editor-title" onClose={onClose}
      bodyClassName="max-h-[70vh] overflow-y-auto">
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); submit(); }}>
        <div>
          <label htmlFor="baseline-name" className={label}>Name</label>
          <input id="baseline-name" className={input} value={name} onChange={(e) => setName(e.target.value)} maxLength={128} />
        </div>
        <div>
          <label htmlFor="baseline-tag" className={label}>Applies to</label>
          <select id="baseline-tag" className={input} value={tagID} onChange={(e) => setTagID(Number(e.target.value))}>
            <option value={0}>All nodes</option>
            {tags.data?.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="baseline-category" className={label}>Category</label>
          <input id="baseline-category" className={cn(input, 'font-mono')} value={category} onChange={(e) => setCategory(e.target.value)} maxLength={64} />
          <p className={help}>
            Nodes are checked against the query <span className="font-mono">osctrl:baseline:{category || '<category>'}</span>, scheduled as a snapshot query.{' '}
            <Link to="/_app/env/$env/config" params={{ env }} className="text-[color:var(--text-link)]">Schedule this query</Link>
          </p>
        </div>
        <div>
          <label htmlFor="baseline-max-age" className={label}>Maximum data age (minutes)</label>
          <input id="baseline-max-age" type="number" min={1} className={input} value={maxAge} onChange={(e) => setMaxAge(Number(e.target.value))} />
          <p className={help}>Older results count as unknown.</p>
        </div>
        {baseline && (
          <label className="flex items-center gap-2 text-sm text-[color:var(--text-1)]">
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled
          </label>
        )}

        <fieldset className="space-y-2">
          <legend className={label}>Expected values</legend>
          <p className={help}>One allowed value per line. A value ending in * matches by prefix.</p>
          {rows.map((r, i) => (
            <div key={i} className="flex items-start gap-2">
              <input aria-label={`Column ${i + 1}`} placeholder="column" className={cn(input, 'w-40 font-mono')} value={r.column}
                onChange={(e) => setRow(i, { column: e.target.value })} />
              <textarea aria-label={`Allowed values for column ${i + 1}`} rows={2} className={cn(input, 'font-mono')} value={r.values}
                onChange={(e) => setRow(i, { values: e.target.value })} />
              <button type="button" aria-label={`Remove column ${i + 1}`} className="mt-2 text-[color:var(--text-3)] hover:text-[color:var(--danger)]"
                onClick={() => setRows((rs) => (rs.length > 1 ? rs.filter((_, j) => j !== i) : [{ column: '', values: '' }]))}>
                <X size={14} aria-hidden />
              </button>
            </div>
          ))}
          {rows.length < MAX_COLUMNS && (
            <button type="button" className="inline-flex items-center gap-1 text-xs text-[color:var(--text-link)]"
              onClick={() => setRows((rs) => [...rs, { column: '', values: '' }])}>
              <Plus size={12} aria-hidden /> Add column
            </button>
          )}
        </fieldset>

        <div className="rounded-md border border-[color:var(--border)] p-3">
          <label htmlFor="baseline-fill-node" className={label}>Fill from a node</label>
          <div className="flex gap-2">
            <input id="baseline-fill-node" aria-label="Node UUID" placeholder="Node UUID" className={cn(input, 'font-mono')}
              value={nodeUUID} onChange={(e) => setNodeUUID(e.target.value)} />
            <Button type="button" variant="ghost" disabled={!nodeUUID.trim() || !category.trim() || fill.isPending} onClick={() => fill.mutate()}>
              Fill
            </Button>
          </div>
          <p className={help}>Copies the values from that node's latest result for this category. Review them before saving.</p>
          {fillMsg && <p role="status" className="mt-1 text-xs text-[color:var(--warning)]">{fillMsg}</p>}
        </div>

        {err && <p role="alert" className="text-xs text-[color:var(--danger)]">{err}</p>}
        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" disabled={save.isPending}>
            {save.isPending ? 'Saving…' : baseline ? 'Save changes' : 'Create baseline'}
          </Button>
        </div>
      </form>
    </ModalShell>
  );
}
