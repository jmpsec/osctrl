import { useState, useEffect, useMemo, useCallback } from 'react';
import { InactiveHoursSetting } from './InactiveHoursSetting';
import { AutoArchiveSetting } from './AutoArchiveSetting';
import { useTranslation } from 'react-i18next';
import { usePageTitle } from '$/lib/usePageTitle';
import { useParams, useNavigate, Link } from '@tanstack/react-router';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  getEnvironment,
  getEnvironmentConfig,
  patchEnvironmentConfig,
  patchEnvironmentIntervals,
  patchEnvironmentExpiration,
  type EnvConfigResponse,
  type EnvConfigPatchRequest,
  type EnvExpirationAction,
  type QueryWarning,
} from '$/api/environments';
import { AuthError, ApiError } from '$/api/client';
import { getPostureProfiles } from '$/api/nodes';
import { getFeatures } from '$/api/features';
import { useOsctrldEnabled } from '$/lib/useOsctrldEnabled';
import type { PostureProfile } from '$/api/types';
import { EnvExtensionsTab } from './EnvExtensionsTab';
import { EnvSensitivePathsTab } from './EnvSensitivePathsTab';
import { EnvConfigHistoryTab } from './EnvConfigHistoryTab';
import { useMe } from '$/lib/useMe';
import { envCaps } from '$/lib/access';
import { EnvOsqueryTab } from './EnvOsqueryTab';
import { applyPostureProfileToSchedule } from './postureSchedule';
import { VulnProfilePicker } from '$/features/vulnerabilities/VulnProfilePicker';
import { cn } from '$/lib/cn';
import { CodeEditor } from '$/components/forms/CodeEditor';
import { DiffView } from '$/components/forms/DiffView';
import { DocsLink } from '$/components/atoms/DocsLink';
import { AssembledConfigCard } from '$/features/enrollment/AssembledConfigCard';
import { StatusBadge } from '$/components/data/StatusBadge';
import { MetadataBadge } from '$/components/data/MetadataBadge';
import { appPath } from '$/lib/base-path'

type SectionKey = 'options' | 'schedule' | 'packs' | 'decorators' | 'atc' | 'flags';
type PostureScheduleEntry = {
  profileID: string;
  queryName: string;
  query: string;
  interval: number;
  platform: string;
  snapshot: boolean;
};

const POSTURE_INTERVALS = [
  { label: 'Daily', seconds: 86400, description: 'Once per day — sufficient for compliance' },
  { label: 'Every 12h', seconds: 43200, description: 'Twice per day — faster detection' },
  { label: 'Every 6h', seconds: 21600, description: 'Four times per day — active monitoring' },
  { label: 'Every 1h', seconds: 3600, description: 'Hourly — high-frequency monitoring' },
];
const POSTURE_QUERY_PREFIX = 'osctrl:posture:';

// docs URLs point at the upstream osquery read-the-docs anchors so an
// operator can jump from the section header straight to the canonical
// reference for that part of the config. `latest` is intentional — pinning
// to a version would drift as osquery releases.
const SECTIONS: {
  key: SectionKey;
  label: string;
  language: string;
  help: string;
  docsUrl: string;
}[] = [
  {
    key: 'options',
    label: 'Options',
    language: 'json',
    help: 'Top-level osquery `options` block.',
    docsUrl: 'https://osquery.readthedocs.io/en/latest/installation/cli-flags/#configuration-control-flags',
  },
  {
    key: 'schedule',
    label: 'Schedule',
    language: 'json',
    help: 'Scheduled query map keyed by name.',
    docsUrl: 'https://osquery.readthedocs.io/en/latest/deployment/configuration/#schedule',
  },
  {
    key: 'packs',
    label: 'Packs',
    language: 'json',
    help: 'Named query packs delivered with the config.',
    docsUrl: 'https://osquery.readthedocs.io/en/latest/deployment/configuration/#query-packs',
  },
  {
    key: 'decorators',
    label: 'Decorators',
    language: 'json',
    help: 'Decorator queries that prefix every result.',
    docsUrl: 'https://osquery.readthedocs.io/en/latest/deployment/configuration/#decorator-queries',
  },
  {
    key: 'atc',
    label: 'ATC',
    language: 'json',
    help: 'Auto Table Construction — third-party SQLite virtual tables.',
    docsUrl: 'https://osquery.readthedocs.io/en/latest/deployment/configuration/#automatic-table-construction',
  },
  {
    key: 'flags',
    label: 'Flags',
    language: 'plaintext',
    help: 'CLI flags appended to osquery on startup.',
    docsUrl: 'https://osquery.readthedocs.io/en/latest/installation/cli-flags/',
  },
];

// Names that JavaScript treats specially on an object literal. Assigning
// to `__proto__` mutates the prototype chain instead of creating an own
// property, so the surrounding JSON.stringify silently drops the entry —
// confusing UX, and a real prototype-pollution bug waiting to happen if
// someone copies the AddOptionForm / AddScheduledQueryForm pattern into a
// path that reads off `parsed` later. Rejected up front by both inline
// forms below.
const RESERVED_OPTION_NAMES = new Set(['__proto__', 'constructor', 'prototype']);

/** The saved queries osquery may not be able to run, on every tab since any save can add one. */
function QueryWarnings({ warnings }: { warnings: QueryWarning[] }) {
  if (warnings.length === 0) return null;
  return (
    <details className="px-4 py-2 border-b border-[color:var(--border)] text-xs">
      <summary className="cursor-pointer select-none text-[color:var(--warning)]">
        {warnings.length === 1 ? '1 saved query' : `${warnings.length} saved queries`} may not run in osquery
      </summary>
      <ul className="mt-2 max-h-48 overflow-auto space-y-1 text-[color:var(--text-2)] break-words">
        {warnings.map((w, i) => (
          <li key={i}>
            {w.pack ? `Pack ${w.pack}` : 'Schedule'}
            {w.query && (
              <>
                : <span className="font-mono-tabular text-[color:var(--text-1)]">{w.query}</span>
              </>
            )}
            {' — '}
            {w.problem}
          </li>
        ))}
      </ul>
    </details>
  );
}

export function EnvConfigPage() {
  const { t } = useTranslation();
  usePageTitle(t('pageTitle.configuration'));
  const { env } = useParams({ from: '/_app/env/$env/config' });
  const navigate = useNavigate({ from: '/_app/env/$env/config' });
  const qc = useQueryClient();

  const envQuery = useQuery({
    queryKey: ['environment', env],
    queryFn: () => getEnvironment(env),
    staleTime: 60_000,
  });

  const cfgQuery = useQuery({
    queryKey: ['environment-config', env],
    queryFn: () => getEnvironmentConfig(env),
    staleTime: 60_000,
  });

  // Local working buffer keyed by section. We seed it from the server snapshot
  // the first time the data arrives, then leave the user's edits alone until
  // they save or explicitly reset.
  const [draft, setDraft] = useState<EnvConfigResponse | null>(null);
  const [saveErr, setSaveErr] = useState<string | null>(null);
  const [showPosturePicker, setShowPosturePicker] = useState(false);
  const [postureAggressiveness, setPostureAggressiveness] = useState(1);
  const [showVulnPicker, setShowVulnPicker] = useState(false);
  const closeVulnPicker = useCallback(() => setShowVulnPicker(false), []);
  type TabKey = 'settings' | SectionKey | 'posture' | 'extensions' | 'osquery' | 'sensitive' | 'assembled' | 'history';
  const [activeTab, setActiveTab] = useState<TabKey>('settings');
  const featuresQuery = useQuery({
    queryKey: ['features'],
    queryFn: () => getFeatures(),
    staleTime: 5 * 60_000,
  });
  const { enabled: osctrldEnabled } = useOsctrldEnabled();
  const { data: me } = useMe();
  // A selected osctrld tab falls back to the default once osctrld is off.
  useEffect(() => {
    if (!osctrldEnabled && (activeTab === 'extensions' || activeTab === 'osquery')) setActiveTab('settings');
  }, [osctrldEnabled, activeTab]);
  const postureEnabled = featuresQuery.data?.posture === true;
  const vulnsEnabled = featuresQuery.data?.vulnerabilities === true;
  const postureProfilesQuery = useQuery({
    queryKey: ['posture-profiles'],
    queryFn: () => getPostureProfiles(),
    enabled: (showPosturePicker || activeTab === 'posture') && postureEnabled,
    staleTime: 5 * 60_000,
    retry: 1,
  });
  const postureProfiles = postureProfilesQuery.data;
  useEffect(() => {
    if (!postureEnabled && showPosturePicker) {
      setShowPosturePicker(false);
    }
  }, [postureEnabled, showPosturePicker]);
  const [diffsOpen, setDiffsOpen] = useState<Record<SectionKey, boolean>>({
    options: false,
    schedule: false,
    packs: false,
    decorators: false,
    atc: false,
    flags: false,
  });

  // Page is tabbed: 'settings' (intervals + expiration), one tab per
  // config SECTION. The "settings" default keeps the slider-based forms
  // up-front so an operator who lands here to tune pull intervals doesn't
  // scroll past six 280px Monaco editors first.

  useEffect(() => {
    if (cfgQuery.data && draft === null) {
      setDraft(cfgQuery.data);
    }
  }, [cfgQuery.data, draft]);

  const dirty = useMemo(() => {
    if (!cfgQuery.data || !draft) return new Set<SectionKey>();
    const out = new Set<SectionKey>();
    for (const { key } of SECTIONS) {
      if (cfgQuery.data[key] !== draft[key]) out.add(key);
    }
    return out;
  }, [cfgQuery.data, draft]);

  const saveAll = useMutation({
    mutationFn: () => {
      if (!cfgQuery.data || !draft) {
        throw new Error('No data loaded.');
      }
      const body: EnvConfigPatchRequest = {};
      for (const { key } of SECTIONS) {
        if (cfgQuery.data[key] !== draft[key]) {
          body[key] = draft[key];
        }
      }
      return patchEnvironmentConfig(env, body);
    },
    onSuccess: (data) => {
      setDraft(data);
      setSaveErr(null);
      void qc.invalidateQueries({ queryKey: ['environment-config', env] });
    },
    onError: (e) => {
      if (e instanceof AuthError) {
        window.location.href = appPath('/login');
        return;
      }
      if (e instanceof ApiError && e.status === 400) {
        setSaveErr(e.message);
        return;
      }
      setSaveErr(e instanceof Error ? e.message : 'Save failed');
    },
  });

  const saveOne = useMutation({
    mutationFn: ({ key, value }: { key: SectionKey; value: string }) => {
      const body: EnvConfigPatchRequest = { [key]: value };
      return patchEnvironmentConfig(env, body);
    },
    onSuccess: (data) => {
      setDraft(data);
      setSaveErr(null);
      void qc.invalidateQueries({ queryKey: ['environment-config', env] });
    },
    onError: (e) => {
      if (e instanceof AuthError) {
        window.location.href = appPath('/login');
        return;
      }
      if (e instanceof ApiError && e.status === 400) {
        setSaveErr(e.message);
        return;
      }
      setSaveErr(e instanceof Error ? e.message : 'Save failed');
    },
  });

  function applyPostureProfile(profile: PostureProfile) {
    const interval = POSTURE_INTERVALS[postureAggressiveness - 1]?.seconds ?? 86400;
    if (!draft) return;
    try {
      const schedule = applyPostureProfileToSchedule(draft.schedule, profile, interval);
      setDraft({ ...draft, schedule });
      setSaveErr(null);
      setShowPosturePicker(false);
    } catch (error) {
      setSaveErr(error instanceof Error ? error.message : 'Schedule must be a JSON object.');
    }
  }

  // Inventory profiles share the posture profile shape and carry full
  // osctrl:vuln: query names, so the posture merge applies unchanged.
  // Inventory is collected daily; there is no frequency slider.
  function applyVulnProfile(profile: PostureProfile) {
    if (!draft) return;
    try {
      const schedule = applyPostureProfileToSchedule(draft.schedule, profile, 86400);
      setDraft({ ...draft, schedule });
      setSaveErr(null);
      setShowVulnPicker(false);
    } catch (error) {
      setSaveErr(error instanceof Error ? error.message : 'Schedule must be a JSON object.');
    }
  }

  if (envQuery.isError && envQuery.error instanceof AuthError) {
    void navigate({ to: '/login' });
    return null;
  }

  if (envQuery.isLoading || cfgQuery.isLoading || !draft) {
    return (
      <div className="p-6">
        <div className="h-6 w-48 bg-[color:var(--bg-3)] rounded animate-pulse mb-4" />
        <div className="h-32 w-full bg-[color:var(--bg-3)] rounded animate-pulse" />
      </div>
    );
  }

  if (envQuery.isError || cfgQuery.isError) {
    const err = envQuery.error ?? cfgQuery.error;
    return (
      <div className="p-6 text-sm">
        <p className="text-[color:var(--danger)]">
          {err instanceof Error ? err.message : 'Failed to load environment config.'}
        </p>
      </div>
    );
  }

  const envInfo = envQuery.data;
  const canManage = !!envInfo && envCaps(me, envInfo.uuid).manage;

  return (
    <div className="flex flex-col h-full min-h-0">
      <div className="flex items-center gap-3 px-4 py-3 border-b border-[color:var(--border)] flex-wrap">
        <Link
          to="/_app/environments"
          className="text-xs text-[color:var(--text-3)] hover:text-[color:var(--text-1)]"
        >
          ← Environments
        </Link>
        <h1 className="font-display text-lg font-semibold text-[color:var(--text-1)]">
          {envInfo?.name ?? env}
        </h1>
        <span className="text-xs font-mono-tabular text-[color:var(--text-3)]">
          {envInfo?.uuid}
        </span>

        <div className="ml-auto flex items-center gap-2">
          <span className="text-xs text-[color:var(--text-3)] tabular-nums">
            {dirty.size > 0 ? `${dirty.size} unsaved section${dirty.size === 1 ? '' : 's'}` : 'all sections saved'}
          </span>
          <button
            type="button"
            onClick={() => {
              if (cfgQuery.data) setDraft(cfgQuery.data);
              setSaveErr(null);
            }}
            disabled={dirty.size === 0}
            className={cn(
              'px-3 py-1.5 text-xs font-medium rounded text-[color:var(--text-2)] hover:text-[color:var(--text-1)] hover:bg-[color:var(--bg-3)] transition-colors',
              'disabled:opacity-40 disabled:cursor-not-allowed',
            )}
          >
            Reset
          </button>
          <button
            type="button"
            disabled={dirty.size === 0 || saveAll.isPending}
            onClick={() => saveAll.mutate()}
            className={cn(
              'px-3 py-1.5 text-xs font-medium rounded-md',
              'bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)]',
              'transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]',
              'disabled:opacity-50 disabled:cursor-not-allowed',
            )}
          >
            {saveAll.isPending ? 'Saving…' : 'Save all changes'}
          </button>
        </div>
      </div>

      {/* ── Tab bar ──
          Settings tab first (slider-based, no Monaco) so the page loads
          cheap on first view. Each section tab carries its dirty-state
          dot so operators can see at a glance which sections have
          pending edits without clicking through every tab. */}
      <div
        role="tablist"
        aria-label={t('envConfig.sections')}
        className="flex items-center gap-1 px-2 border-b border-[color:var(--border)] overflow-x-auto"
      >
        <TabButton
          id="settings"
          label={t('nav.settings')}
          active={activeTab === 'settings'}
          onClick={() => setActiveTab('settings')}
        />
        {SECTIONS.map(({ key, label }) => (
          <TabButton
            key={key}
            id={key}
            label={label}
            active={activeTab === key}
            dirty={dirty.has(key)}
            onClick={() => setActiveTab(key)}
          />
        ))}
        {postureEnabled && (
          <TabButton
            id="posture"
            label={t('nodeDetail.posture')}
            active={activeTab === 'posture'}
            dirty={dirty.has('schedule')}
            onClick={() => setActiveTab('posture')}
          />
        )}
        {osctrldEnabled && (
          <>
            <TabButton
              id="extensions"
              label="Extensions"
              active={activeTab === 'extensions'}
              onClick={() => setActiveTab('extensions')}
            />
            <TabButton
              id="osquery"
              label="Osquery"
              active={activeTab === 'osquery'}
              onClick={() => setActiveTab('osquery')}
            />
          </>
        )}
        {canManage && (
          <TabButton
            id="sensitive"
            label="Sensitive paths"
            active={activeTab === 'sensitive'}
            onClick={() => setActiveTab('sensitive')}
          />
        )}
        <TabButton
          id="assembled"
          label={t('envConfig.fullConfiguration')}
          active={activeTab === 'assembled'}
          onClick={() => {
            if (activeTab === 'assembled') {
              void qc.invalidateQueries({ queryKey: ['env', env, 'assembled-config'] });
            }
            setActiveTab('assembled');
          }}
        />
        {canManage && (
          <TabButton
            id="history"
            label="History"
            active={activeTab === 'history'}
            onClick={() => setActiveTab('history')}
          />
        )}
      </div>

      {saveErr && (
        <div className="px-4 py-2 border-b border-[color:var(--border)]">
          <p
            role="alert"
            className="text-xs text-[color:var(--danger)] bg-[rgba(var(--danger-r),var(--danger-g),var(--danger-b),0.08)] px-3 py-2 rounded-md"
          >
            {saveErr}
          </p>
        </div>
      )}

      <QueryWarnings warnings={cfgQuery.data?.warnings ?? []} />

      <div className="flex-1 overflow-auto min-h-0 p-4 space-y-4">
        {activeTab === 'settings' && (
          <>
            {envInfo && <InactiveHoursSetting key={env} env={env} envUuid={envInfo.uuid} />}
            {canManage && <AutoArchiveSetting key={`archive-${env}`} env={env} />}
            {envInfo && (
              <IntervalsCard env={env} envInfo={envInfo} qc={qc} />
            )}
            {envInfo && (
              <ExpirationCard env={env} qc={qc} />
            )}
          </>
        )}

        {activeTab === 'assembled' && (
          <AssembledConfigCard env={env} />
        )}

        {osctrldEnabled && activeTab === 'extensions' && <EnvExtensionsTab env={env} />}
        {osctrldEnabled && activeTab === 'osquery' && <EnvOsqueryTab env={env} />}
        {canManage && envInfo && activeTab === 'sensitive' && (
          <EnvSensitivePathsTab env={env} envUuid={envInfo.uuid} />
        )}
        {canManage && activeTab === 'history' && (
          <EnvConfigHistoryTab
            env={env}
            hasUnsaved={dirty.size > 0}
            onRestored={(conf) => {
              qc.setQueryData(['environment-config', env], conf);
              setDraft(conf);
              setSaveErr(null);
            }}
          />
        )}

        {activeTab === 'posture' && postureEnabled && (
          <PostureScheduleEditor
            schedule={draft.schedule}
            saving={saveOne.isPending}
            onSave={(schedule) => saveOne.mutate({ key: 'schedule', value: schedule })}
            profiles={postureProfiles ?? []}
          />
        )}

        {SECTIONS.map(({ key, label, language, help, docsUrl }) => {
          if (activeTab !== key) return null;
          const isDirty = dirty.has(key);
          const before = cfgQuery.data?.[key] ?? '';
          const after = draft[key];
          return (
            <section
              key={key}
              className="border border-[color:var(--border)] rounded-md overflow-hidden bg-[color:var(--bg-2)]"
              role="tabpanel"
              aria-labelledby={`tab-${key}`}
            >
              <header className="flex items-center gap-3 px-3 py-2 bg-[color:var(--bg-0)] border-b border-[color:var(--border)]">
                <h2
                  id={`section-${key}-label`}
                  className="font-display text-sm font-semibold text-[color:var(--text-1)]"
                >
                  {label}
                </h2>
                <DocsLink href={docsUrl} label={`${label.toLowerCase()} docs`} />
                <p className="text-xs text-[color:var(--text-3)] truncate flex-1">{help}</p>
                {isDirty && <StatusBadge variant="warning" label={t('settingsPage.pending')} />}
                <button
                  type="button"
                  disabled={!isDirty}
                  onClick={() =>
                    setDiffsOpen((s) => ({ ...s, [key]: !s[key] }))
                  }
                  className={cn(
                    'text-xs px-2 py-0.5 rounded text-[color:var(--text-2)] hover:text-[color:var(--text-1)] hover:bg-[color:var(--bg-3)]',
                    'disabled:opacity-40 disabled:cursor-not-allowed',
                  )}
                >
                  {diffsOpen[key] ? 'Hide diff' : 'Show diff'}
                </button>
                <button
                  type="button"
                  disabled={!isDirty || saveOne.isPending}
                  onClick={() => saveOne.mutate({ key, value: after })}
                  className={cn(
                    'text-xs px-2 py-0.5 rounded font-medium',
                    'bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)]',
                    'disabled:opacity-40 disabled:cursor-not-allowed',
                  )}
                >
                  Save section
                </button>
              </header>

              {/* Per-section inline form: Options + Schedule get the
                  legacy admin's add-row affordance so operators don't
                  have to know JSON to append a new entry. The forms
                  parse the current draft, mutate the parsed object,
                  re-serialize, and stuff it back into the draft state —
                  same path Save section already validates. */}
              {key === 'options' && (
                <AddOptionForm
                  draftValue={after}
                  onAdd={(next) =>
                    setDraft((d) => (d ? { ...d, options: next } : d))
                  }
                />
              )}
              {key === 'schedule' && (
                <>
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs font-semibold uppercase tracking-[0.12em] text-[color:var(--text-3)]">Quick add</span>
                    <div className="flex items-center gap-2">
                      {vulnsEnabled && (
                        <button
                          type="button"
                          onClick={() => setShowVulnPicker(true)}
                          className={cn(
                            'px-2.5 py-1 text-xs font-medium rounded',
                            'text-[color:var(--signal)] border border-[color:var(--signal)]/30',
                            'hover:bg-[color:var(--signal)]/10 transition-colors',
                          )}
                        >
                          {t('vulns.addInventory')}
                        </button>
                      )}
                      {postureEnabled && (
                        <button
                          type="button"
                          onClick={() => setShowPosturePicker(true)}
                          className={cn(
                            'px-2.5 py-1 text-xs font-medium rounded',
                            'text-[color:var(--signal)] border border-[color:var(--signal)]/30',
                            'hover:bg-[color:var(--signal)]/10 transition-colors',
                          )}
                        >
                          Add posture checks
                        </button>
                      )}
                    </div>
                  </div>
                  <AddScheduledQueryForm
                    draftValue={after}
                    onAdd={(next) =>
                      setDraft((d) => (d ? { ...d, schedule: next } : d))
                    }
                  />
                </>
              )}

              <CodeEditor
                aria-labelledby={`section-${key}-label`}
                value={after}
                language={language}
                onChange={(v) =>
                  setDraft((d) => (d ? { ...d, [key]: v } : d))
                }
                height="calc(100vh - 220px)"
              />
              {isDirty && diffsOpen[key] && (
                <div className="p-3 border-t border-[color:var(--border)]">
                  <DiffView before={before} after={after} />
                </div>
              )}
            </section>
          );
        })}
      </div>
      {showVulnPicker && <VulnProfilePicker onPick={applyVulnProfile} onClose={closeVulnPicker} />}
      {showPosturePicker && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40" onClick={() => setShowPosturePicker(false)}>
          <div className="bg-[color:var(--bg-2)] rounded-md border border-[color:var(--border)] max-w-2xl w-full mx-4 max-h-[80vh] overflow-auto" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between px-5 py-3 border-b border-[color:var(--border)]">
              <h2 className="text-sm font-display font-semibold text-[color:var(--text-1)]">Posture check profiles</h2>
              <button type="button" onClick={() => setShowPosturePicker(false)} className="text-[color:var(--text-3)] hover:text-[color:var(--text-1)]">X</button>
            </div>
            <div className="p-4 space-y-4">
              <div className="rounded-md border border-[color:var(--border)] bg-[color:var(--bg-3)] p-3">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-semibold text-[color:var(--text-2)]">Check frequency</span>
                  <span className="text-xs font-medium text-[color:var(--signal)]">
                    {POSTURE_INTERVALS[postureAggressiveness - 1]?.label ?? 'Daily'}
                  </span>
                </div>
                <input
                  type="range"
                  min={1}
                  max={4}
                  step={1}
                  value={postureAggressiveness}
                  onChange={(e) => setPostureAggressiveness(Number(e.target.value))}
                  className="w-full accent-[color:var(--signal)]"
                />
                <div className="flex justify-between mt-1">
                  {POSTURE_INTERVALS.map((p, i) => (
                    <button
                      type="button"
                      key={p.label}
                      className={cn(
                        'text-xs font-medium cursor-pointer select-none',
                        postureAggressiveness === i + 1
                          ? 'text-[color:var(--signal)]'
                          : 'text-[color:var(--text-3)] hover:text-[color:var(--text-2)]',
                      )}
                      onClick={() => setPostureAggressiveness(i + 1)}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
                <p className="mt-1.5 text-xs text-[color:var(--text-3)] leading-relaxed">
                  {POSTURE_INTERVALS[postureAggressiveness - 1]?.description}
                </p>
              </div>

              <div className="space-y-3">
                {postureProfilesQuery.isLoading && (
                  <p className="text-xs text-[color:var(--text-3)] text-center py-4">Loading posture profiles...</p>
                )}
                {postureProfilesQuery.isError && (
                  <div className="text-center py-4 space-y-2">
                    <p className="text-xs text-[color:var(--danger)]">Failed to load posture profiles.</p>
                    <button type="button" onClick={() => void postureProfilesQuery.refetch()} className="text-xs text-[color:var(--signal)] hover:underline">Retry loading profiles</button>
                  </div>
                )}
                {(postureProfiles ?? []).map((profile: PostureProfile) => (
                  <div key={profile.id} className="rounded-md border border-[color:var(--border)] p-4">
                    <div className="flex items-center justify-between mb-2">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-[color:var(--text-1)]">{profile.name}</span>
                        <MetadataBadge>
                          {profile.platform === 'darwin'
                            ? 'macOS'
                            : profile.platform.charAt(0).toUpperCase() + profile.platform.slice(1)}
                        </MetadataBadge>
                      </div>
                      <button type="button" onClick={() => applyPostureProfile(profile)} className="px-2 py-1 text-xs font-medium rounded text-[color:var(--signal)] hover:bg-[color:var(--signal)]/10 transition-colors" aria-label={`Add ${profile.name} to schedule`}>Add to schedule</button>
                    </div>
                    <p className="text-xs text-[color:var(--text-3)] mb-2">{profile.description}</p>
                    <div className="flex flex-wrap gap-1">
                      {Object.keys(profile.queries).map((name) => (
                        <MetadataBadge key={name}>{name}</MetadataBadge>
                      ))}
                    </div>
                  </div>
                ))}
                {postureProfilesQuery.isSuccess && (postureProfiles?.length ?? 0) === 0 && (
                  <p className="text-xs text-[color:var(--text-3)] text-center py-4">No posture profiles available.</p>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// TabButton — underline tab matching the rest of the SPA. Renders a small
// dot to the right of the label when `dirty` so unsaved edits in non-active
// sections are visible without switching tabs.
// ---------------------------------------------------------------------------
function TabButton({
  id,
  label,
  active,
  dirty,
  onClick,
}: {
  id: string;
  label: string;
  active: boolean;
  dirty?: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      role="tab"
      id={`tab-${id}`}
      aria-selected={active}
      onClick={onClick}
      className={cn(
        'inline-flex items-center gap-1.5 px-3 pt-2 pb-1.5 text-xs whitespace-nowrap',
        'border-b-2 transition-colors',
        'focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]',
        active
          ? 'border-[color:var(--signal)] text-[color:var(--text-1)] font-semibold'
          : 'border-transparent text-[color:var(--text-3)] hover:text-[color:var(--text-1)]',
      )}
    >
      {label}
      {dirty && (
        <span
          aria-hidden
          className="w-1.5 h-1.5 rounded-full bg-[color:var(--warning)]"
          title="Unsaved changes"
        />
      )}
    </button>
  );
}

function PostureScheduleEditor({
  schedule,
  saving,
  onSave,
  profiles,
}: {
  schedule: string;
  saving: boolean;
  onSave: (schedule: string) => void;
  profiles: PostureProfile[];
}) {
  const parsed = useMemo(() => parsePostureSchedule(schedule, profiles), [schedule, profiles]);
  const [rows, setRows] = useState<PostureScheduleEntry[]>(parsed.entries);
  const [error, setError] = useState<string | null>(parsed.error);

  useEffect(() => {
    setRows(parsed.entries);
    setError(parsed.error);
  }, [parsed]);

  function updateRow(index: number, patch: Partial<PostureScheduleEntry>) {
    setRows((current) => current.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  }

  function updateProfile(index: number, profileID: string) {
    const profile = profiles.find((p) => p.id === profileID);
    setRows((current) => current.map((row, i) => (
      i === index
        ? { ...row, profileID, platform: profile?.platform || row.platform }
        : row
    )));
  }

  function saveRows() {
    try {
      onSave(buildScheduleWithPosture(schedule, rows));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Invalid posture checks.');
    }
  }

  return (
    <section
      className="border border-[color:var(--border)] rounded-md overflow-hidden bg-[color:var(--bg-2)]"
      role="tabpanel"
      aria-labelledby="tab-posture"
    >
      <header className="flex items-center gap-3 px-3 py-2 bg-[color:var(--bg-0)] border-b border-[color:var(--border)]">
        <h2 className="font-display text-sm font-semibold text-[color:var(--text-1)]">Posture</h2>
        <p className="text-xs text-[color:var(--text-3)] truncate flex-1">
          Environment posture checks stored in this environment's schedule.
        </p>
        <button
          type="button"
          onClick={() =>
            setRows((current) => [
              ...current,
              {
                profileID: '',
                queryName: POSTURE_QUERY_PREFIX + 'new_check',
                query: 'SELECT 1',
                interval: 86400,
                platform: '',
                snapshot: true,
              },
            ])
          }
          className="text-xs px-2 py-0.5 rounded text-[color:var(--signal)] hover:bg-[color:var(--signal)]/10"
        >
          Add check
        </button>
        <button
          type="button"
          disabled={saving}
          onClick={saveRows}
          className={cn(
            'text-xs px-2 py-0.5 rounded font-medium',
            'bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)]',
            'disabled:opacity-40 disabled:cursor-not-allowed',
          )}
        >
          {saving ? 'Saving…' : 'Save posture checks'}
        </button>
      </header>

      {error && (
        <p role="alert" className="m-3 text-xs text-[color:var(--danger)]">
          {error}
        </p>
      )}

      <div className="divide-y divide-[color:var(--border)]">
        {rows.length === 0 && (
          <div className="p-4 text-xs text-[color:var(--text-3)]">
            No posture checks in this environment schedule.
          </div>
        )}
        {rows.map((row, index) => (
          <div key={index} className="p-3 grid gap-3 lg:grid-cols-[150px_minmax(180px,240px)_1fr_90px_110px_80px_auto] items-start">
            <label className="space-y-1">
              <span className="block text-xs font-medium uppercase tracking-[0.1em] text-[color:var(--text-3)]">
                Profile
              </span>
              <select
                aria-label="Profile"
                value={row.profileID}
                onChange={(e) => updateProfile(index, e.target.value)}
                className="w-full rounded border border-[color:var(--border)] bg-[color:var(--bg-0)] px-2 py-1 text-xs text-[color:var(--text-1)]"
              >
                <option value="">Custom</option>
                {row.profileID && !profiles.some((profile) => profile.id === row.profileID) && (
                  <option value={row.profileID}>{row.profileID}</option>
                )}
                {profiles.map((profile) => (
                  <option key={profile.id} value={profile.id}>
                    {profile.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1">
              <span className="block text-xs font-medium uppercase tracking-[0.1em] text-[color:var(--text-3)]">
                Query name
              </span>
              <input
                aria-label="Query name"
                value={row.queryName}
                onChange={(e) => updateRow(index, { queryName: e.target.value })}
                className="w-full rounded border border-[color:var(--border)] bg-[color:var(--bg-0)] px-2 py-1 text-xs text-[color:var(--text-1)]"
              />
            </label>
            <label className="space-y-1">
              <span className="block text-xs font-medium uppercase tracking-[0.1em] text-[color:var(--text-3)]">
                Query
              </span>
              <textarea
                aria-label="Query"
                value={row.query}
                onChange={(e) => updateRow(index, { query: e.target.value })}
                rows={2}
                className="w-full rounded border border-[color:var(--border)] bg-[color:var(--bg-0)] px-2 py-1 text-xs text-[color:var(--text-1)] font-mono-tabular"
              />
            </label>
            <label className="space-y-1">
              <span className="block text-xs font-medium uppercase tracking-[0.1em] text-[color:var(--text-3)]">
                Interval
              </span>
              <input
                aria-label="Interval"
                type="number"
                min={0}
                value={row.interval}
                onChange={(e) => updateRow(index, { interval: Number(e.target.value) })}
                className="w-full rounded border border-[color:var(--border)] bg-[color:var(--bg-0)] px-2 py-1 text-xs text-[color:var(--text-1)]"
              />
            </label>
            <label className="space-y-1">
              <span className="block text-xs font-medium uppercase tracking-[0.1em] text-[color:var(--text-3)]">
                Platform
              </span>
              <input
                aria-label="Platform"
                value={row.platform}
                onChange={(e) => updateRow(index, { platform: e.target.value })}
                className="w-full rounded border border-[color:var(--border)] bg-[color:var(--bg-0)] px-2 py-1 text-xs text-[color:var(--text-1)]"
              />
            </label>
            <label className="flex items-center gap-2 pt-5 text-xs text-[color:var(--text-2)]">
              <input
                aria-label="Snapshot"
                type="checkbox"
                checked={row.snapshot}
                onChange={(e) => updateRow(index, { snapshot: e.target.checked })}
                className="accent-[color:var(--signal)]"
              />
              Snapshot
            </label>
            <button
              type="button"
              onClick={() => setRows((current) => current.filter((_, i) => i !== index))}
              className="mt-5 text-xs px-2 py-1 rounded text-[color:var(--danger)] hover:bg-[rgba(var(--danger-r),var(--danger-g),var(--danger-b),0.08)]"
            >
              Remove
            </button>
          </div>
        ))}
      </div>
    </section>
  );
}

function parsePostureSchedule(schedule: string, profiles: PostureProfile[]): {
  entries: PostureScheduleEntry[];
  error: string | null;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(schedule || '{}');
  } catch {
    return { entries: [], error: 'Schedule must be a JSON object.' };
  }
  if (parsed === null || Array.isArray(parsed) || typeof parsed !== 'object') {
    return { entries: [], error: 'Schedule must be a JSON object.' };
  }
  const entries = Object.entries(parsed as Record<string, unknown>)
    .filter(([name]) => name.startsWith(POSTURE_QUERY_PREFIX))
    .map(([queryName, raw]) => {
      const value = raw && typeof raw === 'object' && !Array.isArray(raw)
        ? (raw as Record<string, unknown>)
        : {};
      return {
        profileID: typeof value.profile_id === 'string'
          ? value.profile_id
          : inferProfileID(queryName, value, profiles),
        queryName,
        query: typeof value.query === 'string' ? value.query : '',
        interval: typeof value.interval === 'number' ? value.interval : Number(value.interval ?? 86400),
        platform: typeof value.platform === 'string' ? value.platform : '',
        snapshot: typeof value.snapshot === 'boolean' ? value.snapshot : true,
      };
    });
  return { entries, error: null };
}

function inferProfileID(queryName: string, row: Record<string, unknown>, profiles: PostureProfile[]): string {
  const query = typeof row.query === 'string' ? row.query : '';
  for (const profile of profiles) {
    for (const [category, profileQuery] of Object.entries(profile.queries)) {
      const profileQueryName = profileQuery.query_name || POSTURE_QUERY_PREFIX + category;
      if (profileQueryName === queryName && (!query || profileQuery.query === query)) {
        return profile.id;
      }
    }
  }
  for (const profile of profiles) {
    for (const [category, profileQuery] of Object.entries(profile.queries)) {
      const profileQueryName = profileQuery.query_name || POSTURE_QUERY_PREFIX + category;
      if (profileQueryName === queryName) {
        return profile.id;
      }
    }
  }
  return '';
}

function buildScheduleWithPosture(schedule: string, rows: PostureScheduleEntry[]): string {
  const parsed = JSON.parse(schedule || '{}') as Record<string, unknown>;
  if (parsed === null || Array.isArray(parsed) || typeof parsed !== 'object') {
    throw new Error('Schedule must be a JSON object.');
  }
  for (const key of Object.keys(parsed)) {
    if (key.startsWith(POSTURE_QUERY_PREFIX)) {
      delete parsed[key];
    }
  }
  const seen = new Set<string>();
  for (const row of rows) {
    const queryName = row.queryName.trim();
    if (!queryName) throw new Error('Query name is required.');
    if (!queryName.startsWith(POSTURE_QUERY_PREFIX)) {
      throw new Error(`Query name must start with ${POSTURE_QUERY_PREFIX}.`);
    }
    if (seen.has(queryName)) throw new Error(`Duplicate posture query ${queryName}.`);
    seen.add(queryName);
    if (!row.query.trim()) throw new Error(`Query is required for ${queryName}.`);
    if (!Number.isFinite(row.interval) || row.interval < 0) {
      throw new Error(`Interval must be zero or greater for ${queryName}.`);
    }
    parsed[queryName] = {
      query: row.query.trim(),
      interval: row.interval,
      ...(row.platform.trim() ? { platform: row.platform.trim() } : {}),
      snapshot: row.snapshot,
      ...(row.profileID.trim() ? { profile_id: row.profileID.trim() } : {}),
    };
  }
  return JSON.stringify(parsed, null, 2);
}

// ---------------------------------------------------------------------------
// Intervals card
// ---------------------------------------------------------------------------
function IntervalsCard({
  env,
  envInfo,
  qc,
}: {
  env: string;
  envInfo: { config_interval: number; log_interval: number; query_interval: number };
  qc: ReturnType<typeof useQueryClient>;
}) {
  const [cfg, setCfg] = useState(envInfo.config_interval);
  const [lg, setLg] = useState(envInfo.log_interval);
  const [qr, setQr] = useState(envInfo.query_interval);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    setCfg(envInfo.config_interval);
    setLg(envInfo.log_interval);
    setQr(envInfo.query_interval);
  }, [envInfo.config_interval, envInfo.log_interval, envInfo.query_interval]);

  const dirty =
    cfg !== envInfo.config_interval ||
    lg !== envInfo.log_interval ||
    qr !== envInfo.query_interval;

  const mutation = useMutation({
    mutationFn: () =>
      patchEnvironmentIntervals(env, {
        config_interval: cfg,
        log_interval: lg,
        query_interval: qr,
      }),
    onSuccess: () => {
      setErr(null);
      void qc.invalidateQueries({ queryKey: ['environment', env] });
    },
    onError: (e) => {
      if (e instanceof AuthError) {
        window.location.href = appPath('/login');
        return;
      }
      setErr(e instanceof Error ? e.message : 'Update failed');
    },
  });

  return (
    <section className="border border-[color:var(--border)] rounded-md bg-[color:var(--bg-2)] p-4">
      <h2 className="font-display text-sm font-semibold text-[color:var(--text-1)] mb-2">
        Pull intervals
      </h2>
      <p className="text-xs text-[color:var(--text-3)] mb-3">
        How often each node should poll for config / log / query updates (seconds).
      </p>
      {/* Ranges match the legacy admin's conf.html sliders exactly:
            Configuration  10–600, step 10
            Logging        10–600, step 10
            Query          10–300, step 1
          Same min/max/step keeps fleets that were tuned on legacy
          render identically here. */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <IntervalField
          id="iv-cfg"
          label="Configuration Interval"
          value={cfg}
          onChange={setCfg}
          min={10}
          max={600}
          step={10}
        />
        <IntervalField
          id="iv-log"
          label="Logging Interval"
          value={lg}
          onChange={setLg}
          min={10}
          max={600}
          step={10}
        />
        <IntervalField
          id="iv-qry"
          label="Query Interval"
          value={qr}
          onChange={setQr}
          min={10}
          max={300}
          step={1}
        />
      </div>

      {err && (
        <p
          role="alert"
          className="mt-3 text-xs text-[color:var(--danger)] bg-[rgba(var(--danger-r),var(--danger-g),var(--danger-b),0.08)] px-3 py-2 rounded-md"
        >
          {err}
        </p>
      )}

      <div className="flex justify-end mt-3">
        <button
          type="button"
          disabled={!dirty || mutation.isPending}
          onClick={() => mutation.mutate()}
          className={cn(
            'px-3 py-1.5 text-xs font-medium rounded-md',
            'bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)]',
            'transition-colors disabled:opacity-50 disabled:cursor-not-allowed',
          )}
        >
          {mutation.isPending ? 'Saving…' : 'Save intervals'}
        </button>
      </div>
    </section>
  );
}

/**
 * IntervalField — range slider with live numeric readout, mirroring the
 * legacy admin's conf.html intervals form. min/max/step come from the
 * caller so different fields can have different ranges (the legacy
 * template has Query as 10–300 step 1 while Config/Logging are 10–600
 * step 10). Bounds are also enforced when typing into the number input
 * so the slider and the number stay in sync.
 */
function IntervalField({
  id,
  label,
  value,
  onChange,
  min,
  max,
  step,
}: {
  id: string;
  label: string;
  value: number;
  onChange: (v: number) => void;
  min: number;
  max: number;
  step: number;
}) {
  function clamp(v: number) {
    if (Number.isNaN(v)) return value;
    return Math.min(max, Math.max(min, v));
  }
  return (
    <div>
      <label
        htmlFor={id}
        className="block text-xs font-medium text-[color:var(--text-2)] mb-1.5"
      >
        {label}:{' '}
        <span className="font-semibold text-[color:var(--text-1)] tabular-nums">
          {value}
        </span>{' '}
        <span className="text-[color:var(--text-3)]">seconds</span>
      </label>
      <input
        id={id}
        type="range"
        min={min}
        max={max}
        step={step}
        value={value}
        onChange={(e) => onChange(clamp(Number(e.target.value)))}
        className={cn(
          'w-full accent-[color:var(--signal)] cursor-pointer',
          'focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]',
        )}
        aria-valuemin={min}
        aria-valuemax={max}
        aria-valuenow={value}
      />
      <div className="flex items-center justify-between mt-1 text-xs text-[color:var(--text-3)] tabular-nums">
        <span>{min}</span>
        <input
          type="number"
          min={min}
          max={max}
          step={step}
          value={value}
          onChange={(e) => onChange(clamp(Number(e.target.value)))}
          className={cn(
            'w-16 px-1.5 py-0.5 text-xs rounded',
            'bg-[color:var(--bg-3)] border border-[color:var(--border)]',
            'text-[color:var(--text-1)] text-center tabular-nums',
            'focus:outline focus:outline-1 focus:outline-[color:var(--signal)]',
          )}
          aria-label={`${label} numeric value`}
        />
        <span>{max}</span>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Expiration card
// ---------------------------------------------------------------------------
function ExpirationCard({
  env,
  qc,
}: {
  env: string;
  qc: ReturnType<typeof useQueryClient>;
}) {
  const [err, setErr] = useState<string | null>(null);
  const [pending, setPending] = useState<EnvExpirationAction | null>(null);

  const mutation = useMutation({
    mutationFn: (action: EnvExpirationAction) => patchEnvironmentExpiration(env, { action }),
    onMutate: (action) => setPending(action),
    onSettled: () => setPending(null),
    onSuccess: () => {
      setErr(null);
      void qc.invalidateQueries({ queryKey: ['environment', env] });
    },
    onError: (e) => {
      if (e instanceof AuthError) {
        window.location.href = appPath('/login');
        return;
      }
      setErr(e instanceof Error ? e.message : 'Action failed');
    },
  });

  const actions: { value: EnvExpirationAction; label: string; description: string }[] = [
    { value: 'extend', label: 'Extend', description: 'Push the expiration out by the default window.' },
    { value: 'rotate', label: 'Rotate', description: 'Generate new enroll + remove secrets.' },
    { value: 'expire', label: 'Expire now', description: 'Immediately invalidate the enroll link.' },
    { value: 'not-expire', label: 'Never expire', description: 'Disable expiration entirely.' },
  ];

  return (
    <section className="border border-[color:var(--border)] rounded-md bg-[color:var(--bg-2)] p-4">
      <h2 className="font-display text-sm font-semibold text-[color:var(--text-1)] mb-2">
        Enrollment lifecycle
      </h2>
      <p className="text-xs text-[color:var(--text-3)] mb-3">
        Manage the enroll / remove link expiration for this environment.
      </p>
      <div className="grid grid-cols-2 gap-2">
        {actions.map((a) => (
          <button
            key={a.value}
            type="button"
            disabled={mutation.isPending}
            onClick={() => mutation.mutate(a.value)}
            className={cn(
              'text-left px-3 py-2 rounded-md border border-[color:var(--border)] bg-[color:var(--bg-3)]',
              'hover:border-[color:var(--signal)] hover:bg-[color:var(--bg-3)] transition-colors',
              'disabled:opacity-50 disabled:cursor-not-allowed',
            )}
          >
            <div className="text-xs font-semibold text-[color:var(--text-1)]">
              {pending === a.value ? `${a.label}…` : a.label}
            </div>
            <div className="text-xs text-[color:var(--text-3)] mt-0.5">{a.description}</div>
          </button>
        ))}
      </div>
      {err && (
        <p
          role="alert"
          className="mt-3 text-xs text-[color:var(--danger)] bg-[rgba(var(--danger-r),var(--danger-g),var(--danger-b),0.08)] px-3 py-2 rounded-md"
        >
          {err}
        </p>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// AddOptionForm — inline form for the Options section. Lets operators
// append an option flag (key + typed value) without hand-editing JSON.
//
// On Add: parse the current draft as a JSON object, assign the new
// key with the typed value, re-serialize with 2-space indent so the
// CodeEditor's formatter doesn't re-pivot the whole document, and
// push the result back via onAdd. If the draft doesn't parse cleanly
// we error inline — the operator can fix the JSON manually first,
// then re-use the form.
// ---------------------------------------------------------------------------
function AddOptionForm({
  draftValue,
  onAdd,
}: {
  draftValue: string;
  onAdd: (next: string) => void;
}) {
  const [name, setName] = useState('');
  const [value, setValue] = useState('');
  const [type, setType] = useState<'string' | 'integer' | 'boolean'>('string');
  const [err, setErr] = useState<string | null>(null);

  function handleAdd() {
    setErr(null);
    const trimmedName = name.trim();
    if (!trimmedName) {
      setErr('Option name is required.');
      return;
    }
    if (RESERVED_OPTION_NAMES.has(trimmedName)) {
      setErr(`"${trimmedName}" is a reserved JavaScript property name and can't be used as an option key.`);
      return;
    }
    let parsed: Record<string, unknown>;
    try {
      const obj = JSON.parse(draftValue || '{}') as unknown;
      if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
        setErr('Options section is not a JSON object — fix it manually first.');
        return;
      }
      parsed = obj as Record<string, unknown>;
    } catch {
      setErr('Options section has invalid JSON — fix it manually first.');
      return;
    }
    let coerced: unknown = value;
    if (type === 'integer') {
      const n = Number(value);
      if (!Number.isFinite(n)) {
        setErr('Integer value must be a number.');
        return;
      }
      coerced = n;
    } else if (type === 'boolean') {
      if (value !== 'true' && value !== 'false') {
        setErr('Boolean value must be "true" or "false".');
        return;
      }
      coerced = value === 'true';
    }
    parsed[trimmedName] = coerced;
    onAdd(JSON.stringify(parsed, null, 2));
    setName('');
    setValue('');
  }

  return (
    <div className="px-3 py-2 border-b border-[color:var(--border)] bg-[color:var(--bg-2)]">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="text-xs font-semibold uppercase tracking-[0.12em] text-[color:var(--text-3)] mr-1">
          Add option
        </span>
        <input
          type="text"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="option_name"
          className={cn(
            'flex-1 min-w-[120px] px-2 py-1 rounded text-xs font-mono-tabular',
            'bg-[color:var(--bg-3)] border border-[color:var(--border)] text-[color:var(--text-1)]',
            'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
          )}
        />
        <select
          value={type}
          onChange={(e) => setType(e.target.value as typeof type)}
          className={cn(
            'px-2 py-1 rounded text-xs font-mono-tabular',
            'bg-[color:var(--bg-3)] border border-[color:var(--border)] text-[color:var(--text-2)]',
            'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
          )}
          aria-label="Option value type"
        >
          <option value="string">string</option>
          <option value="integer">integer</option>
          <option value="boolean">boolean</option>
        </select>
        <input
          type="text"
          value={value}
          onChange={(e) => setValue(e.target.value)}
          placeholder={type === 'boolean' ? 'true | false' : type === 'integer' ? '0' : 'value'}
          className={cn(
            'flex-1 min-w-[120px] px-2 py-1 rounded text-xs font-mono-tabular',
            'bg-[color:var(--bg-3)] border border-[color:var(--border)] text-[color:var(--text-1)]',
            'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
          )}
        />
        <button
          type="button"
          onClick={handleAdd}
          className={cn(
            'text-xs px-3 py-1 rounded font-medium',
            'bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)]',
            'transition-colors',
          )}
        >
          Add
        </button>
      </div>
      {err && (
        <p role="alert" className="mt-1.5 text-xs text-[color:var(--danger)]">
          {err}
        </p>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// AddScheduledQueryForm — inline form for the Schedule section.
//
// Same shape as AddOptionForm but the value is an object
//   { "name": { "query": "<SQL>", "interval": <int> } }
// per osquery's schedule format. interval defaults to 60s, matching
// what the legacy admin's add-row affordance seeded the field with.
// ---------------------------------------------------------------------------
function AddScheduledQueryForm({
  draftValue,
  onAdd,
}: {
  draftValue: string;
  onAdd: (next: string) => void;
}) {
  const [name, setName] = useState('');
  const [query, setQuery] = useState('');
  const [interval, setInterval] = useState(60);
  const [err, setErr] = useState<string | null>(null);

  function handleAdd() {
    setErr(null);
    const trimmedName = name.trim();
    const trimmedQuery = query.trim();
    if (!trimmedName) {
      setErr('Query name is required.');
      return;
    }
    if (!trimmedQuery) {
      setErr('Query SQL is required.');
      return;
    }
    if (!Number.isFinite(interval) || interval < 1) {
      setErr('Interval must be a positive integer (seconds).');
      return;
    }
    if (RESERVED_OPTION_NAMES.has(trimmedName)) {
      setErr(`"${trimmedName}" is a reserved JavaScript property name and can't be used as a query name.`);
      return;
    }
    let parsed: Record<string, unknown>;
    try {
      const obj = JSON.parse(draftValue || '{}') as unknown;
      if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
        setErr('Schedule section is not a JSON object — fix it manually first.');
        return;
      }
      parsed = obj as Record<string, unknown>;
    } catch {
      setErr('Schedule section has invalid JSON — fix it manually first.');
      return;
    }
    if (Object.prototype.hasOwnProperty.call(parsed, trimmedName)) {
      setErr(`A query named "${trimmedName}" already exists in the schedule.`);
      return;
    }
    parsed[trimmedName] = { query: trimmedQuery, interval };
    onAdd(JSON.stringify(parsed, null, 2));
    setName('');
    setQuery('');
    setInterval(60);
  }

  return (
    <div className="px-3 py-2 border-b border-[color:var(--border)] bg-[color:var(--bg-2)] space-y-2">
      <div className="flex items-center gap-2">
        <span className="text-xs font-semibold uppercase tracking-[0.12em] text-[color:var(--text-3)]">
          Add scheduled query
        </span>
      </div>
      <div className="flex items-start gap-2 flex-wrap">
        <input
          type="text"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="query_name"
          className={cn(
            'w-[180px] px-2 py-1 rounded text-xs',
            'bg-[color:var(--bg-3)] border border-[color:var(--border)] text-[color:var(--text-1)]',
            'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
          )}
        />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="SELECT … FROM osquery_info;"
          className={cn(
            'flex-1 min-w-[220px] px-2 py-1 rounded text-xs font-mono-tabular',
            'bg-[color:var(--bg-3)] border border-[color:var(--border)] text-[color:var(--text-1)]',
            'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
          )}
        />
        <label className="flex items-center gap-1 text-xs text-[color:var(--text-3)]">
          interval
          <input
            type="number"
            min={1}
            value={interval}
            onChange={(e) => setInterval(Number(e.target.value))}
            className={cn(
              'w-16 px-2 py-1 rounded text-xs text-center tabular-nums',
              'bg-[color:var(--bg-3)] border border-[color:var(--border)] text-[color:var(--text-1)]',
              'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
            )}
          />
          s
        </label>
        <button
          type="button"
          onClick={handleAdd}
          className={cn(
            'text-xs px-3 py-1 rounded font-medium',
            'bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)]',
            'transition-colors',
          )}
        >
          Add
        </button>
      </div>
      {err && (
        <p role="alert" className="text-xs text-[color:var(--danger)]">
          {err}
        </p>
      )}
    </div>
  );
}

export default EnvConfigPage;
