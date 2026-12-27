import { useState, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { usePageTitle } from '$/lib/usePageTitle';
import { useParams, useNavigate, Link } from '@tanstack/react-router';
import { useQuery } from '@tanstack/react-query';
import { runCarve } from '$/api/carves';
import { AuthError } from '$/api/client';
import { listEnvironments } from '$/api/environments';
import { listCarveSamples, type CarveSample } from '$/api/samples';
import type { TargetSelection } from '$/components/forms/TargetSelector';
import { TargetingPanel } from '$/features/queries/components/TargetingPanel';
import { StickyFooter } from '$/features/queries/components/StickyFooter';
import { canCarveByQuery } from '$/lib/access';
import { cn } from '$/lib/cn';
import { useMe } from '$/lib/useMe';
import { StatusBadge } from '$/components/data/StatusBadge';
import { MetadataBadge } from '$/components/data/MetadataBadge';

const PLATFORM_LABELS: Record<CarveSample['platform'], string> = {
  linux: 'Linux',
  darwin: 'macOS',
  windows: 'Windows',
};

const PLATFORM_COLOR: Record<CarveSample['platform'], string> = {
  linux: 'var(--plat-linux, var(--warning))',
  darwin: 'var(--plat-mac, var(--info))',
  windows: 'var(--plat-windows, var(--info))',
};

const EXP_OPTIONS = [
  { label: '1 hour', value: 1 },
  { label: '4 hours', value: 4 },
  { label: '24 hours', value: 24 },
  { label: '7 days', value: 168 },
  { label: 'No expiration', value: 0 },
] as const;

// osquery collects every path the inner query returns.
const CARVE_QUERY_TEMPLATE = `SELECT * FROM carves
WHERE carve = 1 AND path IN (
  SELECT path FROM hash
  WHERE path LIKE '/tmp/%'
    AND sha256 = '<sha256>'
);`;

const EMPTY_TARGET: TargetSelection = {
  uuids: [],
  platforms: [],
  tags: [],
  hosts: [],
};

/**
 * Returns a lightweight string-shape validation result for a forensic file
 * path. Carves require absolute paths; we surface obvious mistakes (relative,
 * empty, whitespace-only) before the operator hits "Start carve".
 *
 * macOS & Linux: must start with `/`.
 * Windows:        must start with a drive letter `X:\` OR `\\` (UNC).
 */
type PathValidation = { kind: 'ok' } | { kind: 'warn' | 'err'; msg: string };

function validatePath(p: string): PathValidation {
  const t = p.trim();
  if (!t) return { kind: 'err', msg: 'Path is required.' };
  // Windows
  if (/^[a-zA-Z]:[\\/]/.test(t) || t.startsWith('\\\\')) return { kind: 'ok' };
  // POSIX absolute
  if (t.startsWith('/')) return { kind: 'ok' };
  return {
    kind: 'warn',
    msg: 'Looks like a relative path — osquery needs an absolute path (e.g. /etc/hosts or C:\\Windows\\…).',
  };
}

export function CarveRunPage() {
  const { t } = useTranslation();
  usePageTitle(t('pageTitle.newCarve'));
  const { env } = useParams({ from: '/_app/env/$env/carves/new' });
  const navigate = useNavigate({ from: '/_app/env/$env/carves/new' });

  const [path, setPath] = useState('');
  const [target, setTarget] = useState<TargetSelection>(EMPTY_TARGET);
  const [expHours, setExpHours] = useState<number>(24);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  const { data: me } = useMe();
  const { data: environments } = useQuery({
    queryKey: ['environments'],
    queryFn: () => listEnvironments(),
    staleTime: 60_000,
  });
  // The route param is the env name or UUID.
  const envUuid = environments?.find((e) => e.name === env || e.uuid === env)?.uuid;
  const showQueryLink = envUuid !== undefined && canCarveByQuery(me, envUuid);

  // Carve sample paths shipped with the binary. Pre-auth endpoint; if it fails
  // we just hide the sample row — the path input still works manually.
  const { data: samples = [] } = useQuery({
    queryKey: ['carve-samples'],
    queryFn: () => listCarveSamples(),
    staleTime: 60 * 60_000,
    retry: 0,
  });

  const samplesByPlatform = useMemo(
    () =>
      samples.reduce<Record<CarveSample['platform'], CarveSample[]>>(
        (acc, s) => {
          (acc[s.platform] ??= []).push(s);
          return acc;
        },
        { linux: [], darwin: [], windows: [] },
      ),
    [samples],
  );

  const pathValidation = validatePath(path);

  async function handleSubmit() {
    const trimmedPath = path.trim();
    if (!trimmedPath) {
      setSubmitError('File path is required.');
      return;
    }
    setIsSubmitting(true);
    setSubmitError(null);
    try {
      const result = await runCarve(env, {
        path: trimmedPath,
        uuid_list: target.uuids.length > 0 ? target.uuids : undefined,
        platform_list: target.platforms.length > 0 ? target.platforms : undefined,
        host_list: target.hosts.length > 0 ? target.hosts : undefined,
        tag_list: target.tags.length > 0 ? target.tags : undefined,
        exp_hours: expHours,
      });
      void navigate({
        to: '/_app/env/$env/carves/$name',
        params: { env, name: result.query_name },
      });
    } catch (err) {
      if (err instanceof AuthError) {
        void navigate({ to: '/login' });
        return;
      }
      setSubmitError(err instanceof Error ? err.message : 'Failed to start carve');
      setIsSubmitting(false);
    }
  }

  return (
    <div className="flex flex-col h-full min-h-0">
      {/* ── Page header ───────────────────────────────────────────────── */}
      <div className="px-6 py-4 border-b border-[color:var(--border)]">
        <div className="text-xs font-medium uppercase tracking-[0.12em] text-[color:var(--text-3)] mb-0.5 select-none">
          carves · new
        </div>
        <h1 className="font-display text-lg font-semibold text-[color:var(--text-1)]">
          Start file carve
        </h1>
        <p className="text-xs text-[color:var(--text-2)] mt-0.5">
          Carves a file from selected nodes; the resulting archive will be downloadable from the
          carve detail page once any node completes.
        </p>
      </div>

      {/* ── Scroll container ──────────────────────────────────────────── */}
      {/* Two-column grid mirroring QueryRunPage: form on the left
          (2/3 width on lg), sticky Targeting on the right (1/3).
          Keeps carves/new and queries/new visually parallel since
          they're functionally siblings. */}
      <div className="flex-1 min-h-0 overflow-auto">
        <div
          className={cn(
            'grid gap-6 p-6',
            'lg:grid-cols-3 max-w-[1400px] mx-auto',
          )}
        >
          {/* ── Left: path + samples + expiration ─────────────────── */}
          <div className="lg:col-span-2 space-y-5">

          {/* ── Path Hero Strip ──────────────────────────────────────── */}
          <section
            className={cn(
              'rounded-xl border bg-[color:var(--bg-1)] px-5 py-4',
              pathValidation.kind === 'err' && path
                ? 'border-[color:var(--danger)]/40'
                : pathValidation.kind === 'warn'
                  ? 'border-[color:var(--warning)]/40'
                  : 'border-[color:var(--border)]',
            )}
            aria-label="File path"
          >
            <div className="flex items-center gap-2 mb-2">
              <svg
                aria-hidden
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.5"
                className="w-4 h-4 text-[color:var(--signal)]"
              >
                <path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z" />
                <path d="M14 2v6h6" />
              </svg>
              <label
                htmlFor="carve-path"
                className="text-[12px] font-medium text-[color:var(--text-1)]"
              >
                File path to carve
              </label>
            </div>

            <input
              id="carve-path"
              type="text"
              value={path}
              onChange={(e) => setPath(e.target.value)}
              placeholder="/etc/hosts  ·  C:\Windows\System32\config\SAM  ·  ~/Library/Keychains/login.keychain-db"
              className={cn(
                'w-full px-3 py-2.5 text-sm rounded-lg border',
                'bg-[color:var(--bg-3)] text-[color:var(--text-1)] font-mono-tabular',
                'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
                pathValidation.kind === 'err' && path
                  ? 'border-[color:var(--danger)]/50'
                  : pathValidation.kind === 'warn'
                    ? 'border-[color:var(--warning)]/50'
                    : 'border-[color:var(--border)]',
              )}
            />

            <div className="mt-2 flex items-center justify-between gap-2 text-xs">
              <span className="text-[color:var(--text-3)]">
                Absolute path on the target host(s). osquery must have read access.
              </span>
              {path && pathValidation.kind !== 'ok' && (
                <StatusBadge
                  variant={pathValidation.kind === 'err' ? 'danger' : 'warning'}
                  label={pathValidation.msg}
                />
              )}
              {path && pathValidation.kind === 'ok' && (
                <StatusBadge variant="success" label="Absolute path" />
              )}
            </div>
            {showQueryLink && (
              <p className="mt-2 text-xs text-[color:var(--text-3)]">
                Don't know the exact path?{' '}
                <Link
                  to="/_app/env/$env/queries/new"
                  params={{ env }}
                  search={{ sql: CARVE_QUERY_TEMPLATE }}
                  className="text-[color:var(--text-link)] hover:underline"
                >
                  Choose files with a query
                </Link>
                , for example by hash.
              </p>
            )}
          </section>

          {/* ── Sample paths (platform-grouped) ──────────────────────── */}
          {samples.length > 0 && (
            <section
              className="rounded-xl border border-[color:var(--border)] bg-[color:var(--bg-2)] px-5 py-4"
              aria-label="Sample forensic paths"
            >
              <div className="text-xs font-medium uppercase tracking-[0.12em] text-[color:var(--text-3)] mb-2.5">
                Sample paths
              </div>
              <div className="space-y-2">
                {(['linux', 'darwin', 'windows'] as const).map((plat) => {
                  const rows = samplesByPlatform[plat];
                  if (!rows || rows.length === 0) return null;
                  return (
                    <div key={plat} className="flex items-start gap-2">
                      <MetadataBadge className="mt-0.5 w-[80px] shrink-0 justify-start gap-1.5">
                        <span
                          aria-hidden
                          className="w-1.5 h-1.5 rounded-full flex-shrink-0"
                          style={{ background: PLATFORM_COLOR[plat] }}
                        />
                        {PLATFORM_LABELS[plat]}
                      </MetadataBadge>
                      <div className="flex flex-wrap gap-1.5 flex-1 min-w-0">
                        {rows.map((s) => {
                          const active = path === s.path;
                          return (
                            <button
                              key={`${s.platform}:${s.path}`}
                              type="button"
                              title={s.notes}
                              onClick={() => setPath(s.path)}
                              aria-pressed={active}
                              className={cn(
                                'px-2 py-0.5 rounded text-xs font-medium',
                                'border transition-colors duration-[120ms]',
                                'focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]',
                                active
                                  ? 'bg-[color:var(--signal)]/15 text-[color:var(--signal-bright,var(--signal))] border-[color:var(--signal)]/40'
                                  : 'bg-[color:var(--bg-3)] text-[color:var(--text-2)] border-[color:var(--border)] hover:text-[color:var(--text-1)] hover:border-[color:var(--border-strong)]',
                              )}
                            >
                              {s.label}
                            </button>
                          );
                        })}
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          )}

          {/* ── Expiration ────────────────────────────────────────────── */}
          <section
            className="rounded-xl border border-[color:var(--border)] bg-[color:var(--bg-2)] px-5 py-4"
            aria-label="Expiration"
          >
            <label
              htmlFor="carve-exp"
              className="block text-xs font-medium uppercase tracking-[0.12em] text-[color:var(--text-3)] mb-2"
            >
              Expiration
            </label>
            <div className="flex flex-wrap gap-1">
              {EXP_OPTIONS.map((opt) => {
                const active = expHours === opt.value;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setExpHours(opt.value)}
                    aria-pressed={active}
                    className={cn(
                      'px-2.5 py-1 text-xs font-medium rounded-md border transition-colors duration-[120ms]',
                      'focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]',
                      active
                        ? 'bg-[color:var(--signal)]/12 text-[color:var(--signal-bright,var(--signal))] border-[color:var(--signal)]/40'
                        : 'bg-[color:var(--bg-3)] text-[color:var(--text-2)] border-[color:var(--border)] hover:text-[color:var(--text-1)]',
                    )}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </section>

          </div>
          {/* ── Right: targeting (sticky) ─────────────────────────── */}
          <aside
            aria-label="Targeting"
            className="lg:col-span-1 space-y-4 lg:sticky lg:top-4 lg:self-start"
          >
            <section className="rounded-xl border border-[color:var(--border)] bg-[color:var(--bg-2)] p-4">
              <h2 className="text-[12px] font-display font-semibold text-[color:var(--text-1)] mb-3">
                Target
              </h2>
              <TargetingPanel value={target} onChange={setTarget} env={env} />
            </section>
          </aside>

        </div>
      </div>

      <StickyFooter
        submitting={isSubmitting}
        disabled={isSubmitting || pathValidation.kind === 'err'}
        message={submitError ? { tone: 'error', text: submitError } : null}
        onSubmit={() => void handleSubmit()}
        onCancel={() => void navigate({ to: '/_app/env/$env/carves', params: { env } })}
        submitLabel="Start carve"
      />
    </div>
  );
}

export default CarveRunPage;
