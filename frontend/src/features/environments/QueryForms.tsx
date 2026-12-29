import { useCallback, useState, type FormEvent, type ReactNode } from 'react';
import { buttonClasses } from '$/components/atoms/Button';
import { Input } from '$/components/atoms/Input';
import { ModalShell } from '$/components/feedback/ModalShell';
import { formatInterval } from '$/lib/time';

// Forms for the schedule and packs sections of the osquery configuration. They
// take and return the section as JSON text, like the editor next to them. An
// edit changes only the fields that were edited: everything else in an entry,
// including keys these forms do not know, stays as it was.

type Obj = Record<string, unknown>;

/** osquery runs nothing less often than once a week. */
const MAX_INTERVAL = 604800;

const isObject = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const asObject = (v: unknown): Obj => (isObject(v) ? v : {});
const text = (v: unknown) => (v === undefined || v === null ? '' : String(v));

function parseSection(value: string): Obj | null {
  try {
    const parsed: unknown = JSON.parse(value.trim() || '{}');
    return isObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** Replaces entry oldName in its place, or appends when there is none. */
function putEntry(all: Obj, oldName: string | undefined, name: string, entry: unknown): Obj {
  if (oldName === undefined) return Object.fromEntries([...Object.entries(all), [name, entry]]);
  return Object.fromEntries(Object.entries(all).map(([k, v]) => (k === oldName ? [name, entry] : [k, v])));
}

const dropEntry = (all: Obj, name: string): Obj => Object.fromEntries(Object.entries(all).filter(([k]) => k !== name));

function nameProblem(all: Obj, oldName: string | undefined, name: string): string | null {
  if (!name) return 'Enter a name.';
  if (['__proto__', 'constructor', 'prototype'].includes(name)) return `"${name}" cannot be used as a name.`;
  if (name !== oldName && Object.hasOwn(all, name)) return `"${name}" already exists.`;
  return null;
}

/** Sets key when its text was edited, or removes it when that left it empty. */
function editText(entry: Obj, key: string, value: string, numeric = false) {
  if (value === text(entry[key])) return;
  if (value === '') delete entry[key];
  else entry[key] = numeric ? Number(value) : value;
}

/** Sets a flag when it was edited, or removes it when it is osquery's default. */
function editFlag(entry: Obj, key: string, value: boolean, standard: boolean) {
  if (value === flag(entry, key, standard)) return;
  if (value === standard) delete entry[key];
  else entry[key] = value;
}

const flag = (entry: Obj, key: string, standard: boolean) => (key in entry ? text(entry[key]) === 'true' : standard);

const wholeNumber = (value: string, max: number) => /^\d+$/.test(value) && Number(value) >= 1 && Number(value) <= max;

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <div className="space-y-1">
      <label className="block space-y-1">
        <span className="block font-medium text-[color:var(--text-2)]">{label}</span>
        {children}
      </label>
      {hint && <p className="text-[color:var(--text-3)]">{hint}</p>}
    </div>
  );
}

const fieldClass =
  'w-full rounded-md border border-[color:var(--border-strong)] bg-[color:var(--bg-1)] px-2.5 py-1.5 text-sm ' +
  'text-[color:var(--text-1)] outline-none focus:border-[color:var(--accent)] focus:shadow-[0_0_0_2px_var(--accent-soft)]';

/** What both a query and a pack can be limited to. */
function Limits({ values, set }: { values: Limit; set: (patch: Partial<Limit>) => void }) {
  return (
    <div className="grid gap-3 sm:grid-cols-3">
      <Field label="Platforms" hint="Empty for all. Separate several with commas.">
        <Input value={values.platform} onChange={(e) => set({ platform: e.target.value })} placeholder="linux,darwin" />
      </Field>
      <Field label="Minimum osquery version">
        <Input value={values.version} onChange={(e) => set({ version: e.target.value })} placeholder="5.0.0" />
      </Field>
      <Field label="Percentage of hosts" hint="Empty for all.">
        <Input value={values.shard} onChange={(e) => set({ shard: e.target.value })} inputMode="numeric" />
      </Field>
    </div>
  );
}

/** The key osctrl reads the tags from; osquery never gets it. */
const TAGS_KEY = 'osctrl_tags';
const readTags = (entry: Obj): string[] => (Array.isArray(entry[TAGS_KEY]) ? entry[TAGS_KEY].map(text) : []);

function editTags(entry: Obj, tags: string[]) {
  if (tags.length > 0) entry[TAGS_KEY] = tags;
  else delete entry[TAGS_KEY];
}

/** The tags a query or pack is for. */
function TagPicker({ available, value, onChange }: { available?: string[]; value: string[]; onChange: (tags: string[]) => void }) {
  const known = available ?? [];
  const names = [...known, ...value.filter((name) => !known.includes(name))];
  return (
    <fieldset>
      <legend className="mb-1 font-medium text-[color:var(--text-2)]">Only hosts tagged</legend>
      {names.length > 0 && (
        <div className="flex max-h-28 flex-wrap gap-x-4 gap-y-1.5 overflow-y-auto rounded-md border border-[color:var(--border)] px-2.5 py-2 text-[color:var(--text-2)]">
          {names.map((name) => (
            <label key={name} className="flex items-center gap-1.5 break-all">
              <input
                type="checkbox"
                checked={value.includes(name)}
                onChange={(e) => onChange(e.target.checked ? [...value, name] : value.filter((v) => v !== name))}
              />
              {available && !available.includes(name) ? `${name} (no such tag)` : name}
            </label>
          ))}
        </div>
      )}
      <p className="mt-1 text-[color:var(--text-3)]">
        {!available ? 'The tags of this environment are not loaded.'
          : names.length === 0 ? 'This environment has no tags.'
            : 'A host needs any one of them. None ticked: every host.'}
      </p>
    </fieldset>
  );
}

interface Limit { platform: string; version: string; shard: string }
const readLimit = (entry: Obj): Limit => ({ platform: text(entry.platform), version: text(entry.version), shard: text(entry.shard) });

function editLimit(entry: Obj, limit: Limit) {
  editText(entry, 'platform', limit.platform.trim());
  editText(entry, 'version', limit.version.trim());
  editText(entry, 'shard', limit.shard.trim(), true);
}

function limitProblem({ shard }: Limit, entry: Obj): string | null {
  const value = shard.trim();
  if (value === '' || value === text(entry.shard) || wholeNumber(value, 100)) return null;
  return 'The percentage of hosts must be a whole number from 1 to 100.';
}

function FormButtons({ error, onClose }: { error: string | null; onClose: () => void }) {
  return (
    <>
      {error && <p role="alert" className="text-[color:var(--danger)]">{error}</p>}
      <div className="flex justify-end gap-2">
        <button type="button" onClick={onClose} className={buttonClasses({ variant: 'ghost' })}>Cancel</button>
        <button type="submit" className={buttonClasses({ variant: 'primary' })}>Apply</button>
      </div>
    </>
  );
}

function QueryModal({ queries, name: oldName, targeting, onApply, onClose }: {
  queries: Obj;
  /** Given for a scheduled query. A query in a pack follows its pack. */
  targeting?: { tags?: string[] };
  /** The query to edit, or undefined to add one. */
  name?: string;
  onApply: (queries: Obj) => void;
  onClose: () => void;
}) {
  const old = oldName === undefined ? {} : asObject(queries[oldName]);
  const [name, setName] = useState(oldName ?? '');
  const [sql, setSQL] = useState(text(old.query));
  const [interval, setInterval] = useState(oldName === undefined ? '3600' : text(old.interval));
  const [snapshot, setSnapshot] = useState(flag(old, 'snapshot', false));
  const [removed, setRemoved] = useState(flag(old, 'removed', true));
  const [denylist, setDenylist] = useState(flag(old, 'denylist', true));
  const [limit, setLimit] = useState(readLimit(old));
  const [tags, setTags] = useState(readTags(old));
  const [error, setError] = useState<string | null>(null);

  function submit(event: FormEvent) {
    event.preventDefault();
    const problem = nameProblem(queries, oldName, name.trim())
      ?? (sql.trim() ? null : 'Enter the SQL.')
      ?? (wholeNumber(interval.trim(), MAX_INTERVAL) ? null : `The interval must be a whole number from 1 to ${MAX_INTERVAL} seconds (one week).`)
      ?? limitProblem(limit, old);
    if (problem) {
      setError(problem);
      return;
    }
    const entry = { ...old };
    if (sql !== text(old.query)) entry.query = sql.trim();
    editText(entry, 'interval', interval.trim(), true);
    editFlag(entry, 'snapshot', snapshot, false);
    editFlag(entry, 'removed', removed, true);
    editFlag(entry, 'denylist', denylist, true);
    editLimit(entry, limit);
    if (targeting) editTags(entry, tags);
    onApply(putEntry(queries, oldName, name.trim(), entry));
    onClose();
  }

  return (
    <ModalShell title={oldName === undefined ? 'Add query' : 'Edit query'} titleId="query-modal-title" onClose={onClose} bodyClassName="max-h-[80vh] overflow-y-auto">
      <form onSubmit={submit} className="space-y-4 text-xs">
        <Field label="Name">
          <Input value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="SQL">
          <textarea value={sql} onChange={(e) => setSQL(e.target.value)} rows={6} spellCheck={false} className={`${fieldClass} font-mono-tabular`} />
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Interval (seconds)">
            <Input value={interval} onChange={(e) => setInterval(e.target.value)} inputMode="numeric" />
          </Field>
          <Field label="Results">
            <select value={snapshot ? 'snapshot' : 'changes'} onChange={(e) => setSnapshot(e.target.value === 'snapshot')} className={fieldClass}>
              <option value="changes">Only what changed since the last run</option>
              <option value="snapshot">All rows on every run (snapshot)</option>
            </select>
          </Field>
        </div>
        <Limits values={limit} set={(patch) => setLimit((l) => ({ ...l, ...patch }))} />
        {targeting && <TagPicker available={targeting.tags} value={tags} onChange={setTags} />}
        <div className="space-y-2 text-[color:var(--text-2)]">
          {!snapshot && (
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={removed} onChange={(e) => setRemoved(e.target.checked)} />
              Log removed rows
            </label>
          )}
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={denylist} onChange={(e) => setDenylist(e.target.checked)} />
            Stop running it if it uses too many resources
          </label>
        </div>
        <FormButtons error={error} onClose={onClose} />
      </form>
    </ModalShell>
  );
}

function PackModal({ packs, name: oldName, availableTags, onApply, onClose }: {
  packs: Obj;
  availableTags?: string[];
  name?: string;
  onApply: (packs: Obj) => void;
  onClose: () => void;
}) {
  const adding = oldName === undefined;
  const stored = adding ? undefined : packs[oldName];
  const old = asObject(stored);
  const [name, setName] = useState(oldName ?? '');
  const [isFile, setIsFile] = useState(typeof stored === 'string');
  const [path, setPath] = useState(typeof stored === 'string' ? stored : '');
  const [limit, setLimit] = useState(readLimit(old));
  const [tags, setTags] = useState(readTags(old));
  const [error, setError] = useState<string | null>(null);

  function submit(event: FormEvent) {
    event.preventDefault();
    const problem = nameProblem(packs, oldName, name.trim())
      ?? (isFile ? (path.trim() ? null : 'Enter the path.') : limitProblem(limit, old));
    if (problem) {
      setError(problem);
      return;
    }
    let pack: unknown = path.trim();
    if (!isFile) {
      const entry: Obj = adding ? { queries: {} } : { ...old };
      editLimit(entry, limit);
      editTags(entry, tags);
      pack = entry;
    }
    onApply(putEntry(packs, oldName, name.trim(), pack));
    onClose();
  }

  return (
    <ModalShell title={adding ? 'Add pack' : 'Edit pack'} titleId="pack-modal-title" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4 text-xs">
        <Field label="Name">
          <Input value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        {adding && (
          <Field label="Queries">
            <select value={isFile ? 'file' : 'here'} onChange={(e) => setIsFile(e.target.value === 'file')} className={fieldClass}>
              <option value="here">Edited here</option>
              <option value="file">In a pack file that is already on the hosts</option>
            </select>
          </Field>
        )}
        {isFile ? (
          <Field label="Path on the hosts">
            <Input value={path} onChange={(e) => setPath(e.target.value)} placeholder="/etc/osquery/packs/it.conf" />
          </Field>
        ) : (
          <>
            <Limits values={limit} set={(patch) => setLimit((l) => ({ ...l, ...patch }))} />
            <TagPicker available={availableTags} value={tags} onChange={setTags} />
          </>
        )}
        <FormButtons error={error} onClose={onClose} />
      </form>
    </ModalShell>
  );
}

/** Reads an osquery pack file, without the comments and continued lines osquery allows in it. */
function parsePackFile(content: string): Obj | string {
  let pack: unknown;
  try {
    pack = JSON.parse(content.replace(/\\\r?\n/g, '').replace(/^[ \t]*(#|\/\/).*$/gm, ''));
  } catch {
    return 'The file is not valid JSON.';
  }
  const queries = Object.entries(asObject(asObject(pack).queries));
  if (queries.length === 0) return 'The file is not a pack: it has no queries.';
  const empty = queries.find(([, q]) => !text(asObject(q).query).trim());
  return empty ? `Query "${empty[0]}" has no SQL.` : asObject(pack);
}

function ImportPackModal({ packs, onApply, onClose }: {
  packs: Obj;
  onApply: (packs: Obj) => void;
  onClose: () => void;
}) {
  const [name, setName] = useState('');
  const [replace, setReplace] = useState(false);
  const [pack, setPack] = useState<Obj | string>('Choose a pack file.');
  const [error, setError] = useState<string | null>(null);
  const exists = Object.hasOwn(packs, name.trim());
  const count = typeof pack === 'string' ? 0 : Object.keys(asObject(pack.queries)).length;

  async function choose(file: File | undefined) {
    if (!file) return;
    const parsed = parsePackFile(await file.text());
    setPack(parsed);
    setError(typeof parsed === 'string' ? parsed : null);
    setName(file.name.replace(/\.[^.]*$/, ''));
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const oldName = exists && replace ? name.trim() : undefined;
    const problem = typeof pack === 'string' ? pack : nameProblem(packs, oldName, name.trim());
    if (problem) {
      setError(problem);
      return;
    }
    onApply(putEntry(packs, oldName, name.trim(), pack));
    onClose();
  }

  return (
    <ModalShell title="Import pack" titleId="import-pack-title" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4 text-xs">
        <Field label="Pack file" hint={count ? `${count} ${count === 1 ? 'query' : 'queries'} found.` : 'An osquery pack: JSON with a "queries" object.'}>
          <input type="file" accept=".conf,.json,application/json" onChange={(e) => void choose(e.target.files?.[0])} className={fieldClass} />
        </Field>
        <Field label="Name">
          <Input value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        {exists && (
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />
            Replace the pack with this name
          </label>
        )}
        <FormButtons error={error} onClose={onClose} />
      </form>
    </ModalShell>
  );
}

/** Downloads a pack, as it is shown, as an osquery pack file. */
function exportPack(name: string, pack: Obj) {
  const url = URL.createObjectURL(new Blob([`${JSON.stringify(pack, null, 2)}\n`], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = `${name}.conf`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

const rowButton = 'px-1.5 py-0.5 rounded text-xs hover:bg-[color:var(--bg-3)]';

function QueryTable({ queries, empty, onEdit, onRemove }: {
  queries: Obj;
  empty: string;
  onEdit: (name: string) => void;
  onRemove: (name: string) => void;
}) {
  const names = Object.keys(queries);
  if (names.length === 0) return <p className="px-3 py-3 text-[color:var(--text-3)]">{empty}</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[720px] table-fixed text-left">
        <thead className="text-[color:var(--text-3)]">
          <tr>
            <th scope="col" className="w-[24%] px-3 py-2 font-semibold">Name</th>
            <th scope="col" className="px-3 py-2 font-semibold">SQL</th>
            <th scope="col" className="w-[70px] px-3 py-2 font-semibold">Every</th>
            <th scope="col" className="w-[90px] px-3 py-2 font-semibold">Results</th>
            <th scope="col" className="w-[110px] px-3 py-2 font-semibold">Platforms</th>
            <th scope="col" className="w-[130px] px-3 py-2"><span className="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {names.map((name) => {
            const query = asObject(queries[name]);
            return (
              <tr key={name} className="border-t border-[color:var(--border)] text-[color:var(--text-2)]">
                <th scope="row" className="px-3 py-2 font-medium break-words text-[color:var(--text-1)]">
                  {name}
                  {readTags(query).length > 0 && (
                    <span className="block font-normal text-[color:var(--text-3)]">Only hosts tagged {readTags(query).join(' or ')}</span>
                  )}
                </th>
                <td className="px-3 py-2"><div className="truncate font-mono-tabular" title={text(query.query)}>{text(query.query)}</div></td>
                <td className="px-3 py-2 whitespace-nowrap">{formatInterval(query.interval)}</td>
                <td className="px-3 py-2">{flag(query, 'snapshot', false) ? 'Snapshot' : 'Changes'}</td>
                <td className="px-3 py-2 break-words">{text(query.platform) || 'All'}</td>
                <td className="px-3 py-2 text-right whitespace-nowrap">
                  <button type="button" aria-label={`Edit ${name}`} onClick={() => onEdit(name)} className={rowButton}>Edit</button>
                  <button type="button" aria-label={`Remove ${name}`} onClick={() => onRemove(name)} className={`${rowButton} text-[color:var(--danger)]`}>Remove</button>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function NotAnObject() {
  return <p role="alert" className="p-3 text-xs text-[color:var(--danger)]">This section is not a valid JSON object. Fix it in the JSON view.</p>;
}

const serialize = (section: Obj) => JSON.stringify(section, null, 2);

interface SectionFormProps {
  /** The section as JSON text. */
  value: string;
  onChange: (value: string) => void;
  /** The names of the environment's tags, once loaded. */
  tags?: string[];
}

export function ScheduleForm({ value, onChange, tags }: SectionFormProps) {
  // The query in the dialog; name is undefined for a new one.
  const [open, setOpen] = useState<{ name?: string } | null>(null);
  const close = useCallback(() => setOpen(null), []);
  const schedule = parseSection(value);
  if (!schedule) return <NotAnObject />;
  return (
    <div className="text-xs">
      <div className="flex justify-end px-3 py-2">
        <button type="button" onClick={() => setOpen({})} className={buttonClasses({ size: 'sm' })}>Add query</button>
      </div>
      <QueryTable
        queries={schedule}
        empty="No scheduled queries."
        onEdit={(name) => setOpen({ name })}
        onRemove={(name) => onChange(serialize(dropEntry(schedule, name)))}
      />
      {open && <QueryModal queries={schedule} name={open.name} targeting={{ tags }} onApply={(next) => onChange(serialize(next))} onClose={close} />}
    </div>
  );
}

export function PacksForm({ value, onChange, tags }: SectionFormProps) {
  const [open, setOpen] = useState<{ pack?: string } | null>(null);
  const [openQuery, setOpenQuery] = useState<{ pack: string; name?: string } | null>(null);
  const close = useCallback(() => setOpen(null), []);
  const closeQuery = useCallback(() => setOpenQuery(null), []);
  const [importing, setImporting] = useState(false);
  const closeImport = useCallback(() => setImporting(false), []);
  const packs = parseSection(value);
  if (!packs) return <NotAnObject />;
  const queriesOf = (pack: string) => asObject(asObject(packs[pack]).queries);
  const setQueries = (pack: string, queries: Obj) =>
    onChange(serialize(putEntry(packs, pack, pack, { ...asObject(packs[pack]), queries })));

  return (
    <div className="text-xs">
      <div className="flex justify-end gap-2 px-3 py-2">
        <button type="button" onClick={() => setImporting(true)} className={buttonClasses({ variant: 'ghost', size: 'sm' })}>Import pack</button>
        <button type="button" onClick={() => setOpen({})} className={buttonClasses({ size: 'sm' })}>Add pack</button>
      </div>
      {Object.keys(packs).length === 0 && <p className="px-3 py-3 text-[color:var(--text-3)]">No packs.</p>}
      {Object.entries(packs).map(([name, stored]) => {
        const isFile = typeof stored === 'string';
        const pack = asObject(stored);
        const discovery = Array.isArray(pack.discovery) ? pack.discovery.length : 0;
        const details = isFile ? [`Pack file on the hosts: ${stored}`] : [
          text(pack.platform) || 'All platforms',
          pack.version ? `osquery ${text(pack.version)} or later` : '',
          pack.shard ? `${text(pack.shard)}% of hosts` : '',
          readTags(pack).length > 0 ? `only hosts tagged ${readTags(pack).join(' or ')}` : '',
          discovery ? `${discovery} discovery ${discovery === 1 ? 'query' : 'queries'}, edited in the JSON view` : '',
        ];
        return (
          <div key={name} role="group" aria-label={`Pack ${name}`} className="border-t border-[color:var(--border)]">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 bg-[color:var(--bg-1)] px-3 py-2">
              <h3 className="text-sm font-semibold break-all text-[color:var(--text-1)]">{name}</h3>
              <p className="min-w-60 flex-1 break-words text-[color:var(--text-3)]">{details.filter(Boolean).join(' · ')}</p>
              {isObject(stored) && (
                <button type="button" onClick={() => setOpenQuery({ pack: name })} className={rowButton}>Add query</button>
              )}
              {(isFile || isObject(stored)) && (
                <button type="button" aria-label={`Edit pack ${name}`} onClick={() => setOpen({ pack: name })} className={rowButton}>Edit pack</button>
              )}
              {isObject(stored) && (
                <button type="button" aria-label={`Export pack ${name}`} onClick={() => exportPack(name, stored)} className={rowButton}>Export</button>
              )}
              <button type="button" aria-label={`Remove pack ${name}`} onClick={() => onChange(serialize(dropEntry(packs, name)))} className={`${rowButton} text-[color:var(--danger)]`}>Remove pack</button>
            </div>
            {isObject(stored) && (
              <QueryTable
                queries={queriesOf(name)}
                empty="No queries in this pack."
                onEdit={(query) => setOpenQuery({ pack: name, name: query })}
                onRemove={(query) => setQueries(name, dropEntry(queriesOf(name), query))}
              />
            )}
          </div>
        );
      })}
      {open && <PackModal packs={packs} name={open.pack} availableTags={tags} onApply={(next) => onChange(serialize(next))} onClose={close} />}
      {importing && <ImportPackModal packs={packs} onApply={(next) => onChange(serialize(next))} onClose={closeImport} />}
      {openQuery && (
        <QueryModal
          queries={queriesOf(openQuery.pack)}
          name={openQuery.name}
          onApply={(next) => setQueries(openQuery.pack, next)}
          onClose={closeQuery}
        />
      )}
    </div>
  );
}
