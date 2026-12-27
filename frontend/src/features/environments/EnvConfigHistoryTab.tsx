import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  getConfigVersion,
  getEnvironmentConfig,
  listConfigVersions,
  restoreConfigVersion,
  type EnvConfigResponse,
} from '$/api/environments';
import type { ConfigVersion } from '$/api/types';
import { buttonClasses } from '$/components/atoms/Button';
import { ModalShell } from '$/components/feedback/ModalShell';
import { DiffView } from '$/components/forms/DiffView';
import { formatAbsolute, formatRelative } from '$/lib/time';

const SECTIONS = [
  ['options', 'Options'],
  ['schedule', 'Schedule'],
  ['packs', 'Packs'],
  ['decorators', 'Decorators'],
  ['atc', 'ATC'],
] as const;

function describe(v: ConfigVersion): string {
  if (v.restored_from) return `Restored version ${v.restored_from}`;
  if (!v.changed) return 'Configuration before the first recorded change';
  return `Changed ${v.changed.split(',').join(', ')}`;
}

/** Earlier osquery configurations of an environment: compare with the current one and restore. */
export function EnvConfigHistoryTab({
  env,
  hasUnsaved,
  onRestored,
}: {
  env: string;
  hasUnsaved: boolean;
  onRestored: (conf: EnvConfigResponse) => void;
}) {
  const [openID, setOpenID] = useState<number | null>(null);
  const { data, isLoading, error } = useQuery({
    queryKey: ['config-versions', env],
    queryFn: () => listConfigVersions(env),
    staleTime: 0,
  });

  if (isLoading) return <p className="text-sm text-[color:var(--text-3)]">Loading history…</p>;
  if (error || !data) {
    return (
      <p role="alert" className="text-sm text-[color:var(--danger)]">
        {error instanceof Error ? error.message : 'Failed to load history'}
      </p>
    );
  }

  return (
    <section className="space-y-3">
      <p className="text-xs text-[color:var(--text-3)]">
        The last 50 versions of this environment's osquery configuration. Flags are not included.
      </p>
      {data.length === 0 ? (
        <p className="text-sm text-[color:var(--text-2)]">
          No configuration changes recorded yet. The current configuration is kept when you next change it.
        </p>
      ) : (
        <ul className="divide-y divide-[color:var(--border)] border border-[color:var(--border)] rounded-md">
          {data.map((v) => (
            <li key={v.id} className="px-3 py-2 text-sm">
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-mono-tabular text-xs text-[color:var(--text-3)]">{v.id}</span>
                <span className="text-[color:var(--text-1)]">{describe(v)}</span>
                <span className="text-xs text-[color:var(--text-3)]" title={formatAbsolute(v.created_at)}>
                  {v.username ? `${v.username} · ` : ''}
                  {formatRelative(v.created_at)}
                </span>
                <button
                  type="button"
                  aria-expanded={openID === v.id}
                  aria-label={`${openID === v.id ? 'Close' : 'Compare'} version ${v.id}`}
                  onClick={() => setOpenID(openID === v.id ? null : v.id)}
                  className={buttonClasses({ variant: 'ghost', size: 'sm', className: 'ml-auto' })}
                >
                  {openID === v.id ? 'Close' : 'Compare'}
                </button>
              </div>
              {openID === v.id && (
                <VersionDiff env={env} id={v.id} hasUnsaved={hasUnsaved} onRestored={onRestored} />
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function VersionDiff({
  env,
  id,
  hasUnsaved,
  onRestored,
}: {
  env: string;
  id: number;
  hasUnsaved: boolean;
  onRestored: (conf: EnvConfigResponse) => void;
}) {
  const qc = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  // Read afresh: someone else may have saved since the page was opened.
  const { data, error } = useQuery({
    queryKey: ['config-versions', env, id],
    queryFn: async () => {
      const [version, current] = await Promise.all([getConfigVersion(env, id), getEnvironmentConfig(env)]);
      return { version, current };
    },
    staleTime: 0,
  });
  const restore = useMutation({
    mutationFn: () => restoreConfigVersion(env, id),
    onSuccess: (conf) => {
      setConfirming(false);
      onRestored(conf);
      return qc.invalidateQueries({ queryKey: ['config-versions', env] });
    },
  });

  if (error) {
    return (
      <p role="alert" className="mt-2 text-xs text-[color:var(--danger)]">
        {error.message}
      </p>
    );
  }
  if (!data) return <p className="mt-2 text-xs text-[color:var(--text-3)]">Loading version…</p>;

  const differing = SECTIONS.filter(([key]) => (data.version[key] ?? '') !== data.current[key]);
  if (differing.length === 0) {
    return <p className="mt-2 text-xs text-[color:var(--text-3)]">This version matches the current configuration.</p>;
  }

  return (
    <div className="mt-3 space-y-3">
      {differing.map(([key, label]) => (
        <div key={key}>
          <h3 className="mb-1 text-xs font-medium text-[color:var(--text-2)]">{label}</h3>
          <DiffView
            before={data.current[key]}
            after={data.version[key] ?? ''}
            leftLabel="Current"
            rightLabel={`Version ${id}`}
          />
        </div>
      ))}
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          disabled={hasUnsaved}
          onClick={() => {
            restore.reset();
            setConfirming(true);
          }}
          className={buttonClasses({ className: 'disabled:opacity-50 disabled:cursor-not-allowed' })}
        >
          Restore version {id}
        </button>
        {hasUnsaved && (
          <span className="text-xs text-[color:var(--text-3)]">Save or reset your unsaved changes first.</span>
        )}
      </div>
      {confirming && (
        <ModalShell
          title={`Restore version ${id}?`}
          titleId="restore-config-version"
          panelClassName="max-w-md"
          onClose={() => setConfirming(false)}
        >
          <div className="space-y-4 p-4 text-sm text-[color:var(--text-2)]">
            <p>
              Replaces {differing.map(([, label]) => label).join(', ')} in {env}. Nodes pick it up at their next
              configuration refresh. You can undo this from the history.
            </p>
            {restore.error && (
              <p role="alert" className="text-xs text-[color:var(--danger)]">
                {restore.error.message}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setConfirming(false)} className={buttonClasses({ variant: 'ghost' })}>
                Cancel
              </button>
              <button
                type="button"
                disabled={restore.isPending}
                onClick={() => restore.mutate()}
                className={buttonClasses()}
              >
                {restore.isPending ? 'Restoring…' : 'Restore'}
              </button>
            </div>
          </div>
        </ModalShell>
      )}
    </div>
  );
}
