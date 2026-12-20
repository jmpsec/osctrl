import { useState, useMemo, useEffect, useCallback, useRef, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { usePageTitle } from '$/lib/usePageTitle';
import { useNavigate } from '@tanstack/react-router';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  listAlertRules,
  createAlertRule,
  updateAlertRule,
  deleteAlertRule,
  listAlertChannels,
  listAlertChannelTypes,
  createAlertChannel,
  testAlertChannel,
  updateAlertChannel,
  deleteAlertChannel,
  listAlertHistory,
  applyAlerts,
  listAlertSilences,
  deleteAlertSilence,
  listAlertAcknowledgements,
  deleteAlertAcknowledgement,
  ALERT_OUTCOME_ACKNOWLEDGED,
  ALERT_OUTCOME_SILENCED,
  type AlertRule,
  type AlertChannel,
  type AlertChannelTypeSpec,
  type AlertFieldSpec,
  type AlertHistoryEntry,
  type AlertRuleRequest,
  type AlertChannelRequest,
} from '$/api/alerts';
import {
  SuppressionsTab,
  SilenceEditorModal,
  AcknowledgementEditorModal,
  type AcknowledgementPreset,
} from './AlertSuppressions';
import { listEnvironments } from '$/api/environments';
import { listAllTags } from '$/api/tags';
import { getFeatures } from '$/api/features';
import { listBaselines } from '$/api/baselines';
import { getServiceCommand } from '$/api/service-config';
import { AuthError } from '$/api/client';
import { formatRelative } from '$/lib/time';
import { useAlertUpdates, useServiceCommandUpdates } from '$/lib/live-updates';
import { SkeletonRow } from '$/components/data/Skeleton';
import { EmptyState } from '$/components/data/EmptyState';
import { ModalShell } from '$/components/feedback/ModalShell';
import { Button } from '$/components/atoms/Button';
import { cn } from '$/lib/cn';
import { useMe } from '$/lib/useMe';
import { canLogContentRule, canSeePage, canWritePage, isSuperuser } from '$/lib/access';
import { StatusBadge } from '$/components/data/StatusBadge';

const GLOBAL_ENV_ID = 0;
// Sentinel for the env selector: no env filter at all, so the list shows
// every environment's rules. GLOBAL_ENV_ID is a real filter (env 0 rows),
// not "everything" — a rule created from a node's page lives in that
// node's environment and was invisible under it.
const ALL_ENVS = -1;

/**
 * Rule sources the form offers. Labels and descriptions are in the
 * alertsPage.sources and alertsPage.sourcesHelp locale keys; fields are the
 * names a pattern can match, shown untranslated.
 */
const RULE_SOURCES = [
  { value: 'result_log' },
  { value: 'status_log' },
  { value: 'query_log' },
  { value: 'node_inactive' },
  { value: 'node_recovered' },
  { value: 'vuln_finding' },
  { value: 'baseline_drift' },
  {
    value: 'santa_event',
    fields: 'decision (BLOCK_BINARY, ALLOW_TEAMID, …), file_sha256, file_path, file_name, executing_user, team_id, signing_id, cd_hash, bundle_id, bundle_name, bundle_version, bundle_path, bundle_hash, cert_sha256, cert_cn, cert_org, cert_ou',
  },
  {
    value: 'santa_file_access',
    fields: 'decision (DENIED, DENIED_INVALID_SIGNATURE, AUDIT_ONLY), target, rule_name, rule_version, process_path, process_sha256, process_signing_id, process_team_id, process_cd_hash',
  },
] as const;

type RuleSource = (typeof RULE_SOURCES)[number]['value'];

/**
 * One-click starting points for the rule form. Same premade rules the node
 * detail page offers, minus the node scope — from here they cover every
 * node in the selected environment.
 */
const RULE_PRESETS = [
  {
    label: 'Errors reported',
    help: 'Any osquery status line at error severity — a failing scheduled query, a bad config, a plugin that will not start. No pattern needed.',
    name: 'errors-reported',
    fields: {
      source: 'status_log',
      status_severity: 'error',
      match_type: 'substring',
      match_field: '',
      match_value: '',
    },
  },
] as const;

/** Sources that match patterns (vs. node-state sources). */
const PATTERN_SOURCES = new Set(['result_log', 'status_log', 'query_log', 'santa_event', 'santa_file_access']);

/** Sources the server treats as log content: superuser or full query tier in
 * the rule's environment. Drift details carry values a node reported. */
const LOG_CONTENT_SOURCES = new Set([...PATTERN_SOURCES, 'baseline_drift']);

/** Thresholds of vulnerability rules. Unknown severity only matches "any";
 * known-exploited findings match every threshold. */
const VULN_THRESHOLDS = [
  { value: 'kev', label: 'Known exploited only' },
  { value: 'critical', label: 'Critical and known exploited' },
  { value: 'high', label: 'High and above' },
  { value: 'medium', label: 'Medium and above' },
  { value: 'low', label: 'Low and above' },
  { value: 'any', label: 'Any, including unknown severity' },
] as const;

function vulnThresholdLabel(value?: string): string {
  return VULN_THRESHOLDS.find((v) => v.value === value)?.label ?? value ?? '—';
}

type Tab = 'rules' | 'channels' | 'history' | 'suppressions';

type RuleModalMode =
  | { kind: 'closed' }
  | { kind: 'create' }
  | { kind: 'edit'; rule: AlertRule };

type ChannelModalMode =
  | { kind: 'closed' }
  | { kind: 'create' }
  | { kind: 'edit'; channel: AlertChannel };

/** The acknowledgement editor opens blank, or prefilled from a History row. */
type AckModalMode =
  | { kind: 'closed' }
  | { kind: 'create'; preset?: AcknowledgementPreset };

function sourceLabel(t: TFunction, source: string): string {
  return RULE_SOURCES.some((s) => s.value === source) ? t(`alertsPage.sources.${source as RuleSource}`) : source;
}

/**
 * Alerts admin page.
 *
 * Four tabs: Rules (what to watch), Channels (where notifications go),
 * History (what was dispatched), Suppressions (what is muted and by whom).
 * Rules and channels are env-scoped with a global fallback (env 0),
 * matching log sinks. Edits queue locally in the database; "Apply changes"
 * hot-reloads osctrl-tls without a restart. Silences and acknowledgements
 * apply immediately and need no reload.
 *
 * Visual/structural conventions mirror LogSinksPage: sticky header,
 * SkeletonRow loading, EmptyState for empty/error, ModalShell dialogs,
 * CSS-var tokens only.
 */
export function AlertsPage() {
  const { t } = useTranslation();
  usePageTitle(t('pageTitle.alerts'));
  const navigate = useNavigate();
  const qc = useQueryClient();

  const { data: me } = useMe();
  const canWrite = canWritePage(me, 'alerts');
  const superuser = isSuperuser(me);
  const [tab, setTab] = useState<Tab>('rules');
  const [selectedEnv, setSelectedEnv] = useState<number>(ALL_ENVS);
  const [ruleModal, setRuleModal] = useState<RuleModalMode>({ kind: 'closed' });
  const [channelModal, setChannelModal] = useState<ChannelModalMode>({ kind: 'closed' });
  const [silenceModal, setSilenceModal] = useState(false);
  const [ackModal, setAckModal] = useState<AckModalMode>({ kind: 'closed' });
  const [applyErr, setApplyErr] = useState<string | null>(null);
  const [applyFlash, setApplyFlash] = useState(false);
  const [reloading, setReloading] = useState(false);
  const [reloadCommandID, setReloadCommandID] = useState<string | undefined>();

  const { data: features } = useQuery({
    queryKey: ['features'],
    queryFn: () => getFeatures(),
    staleTime: 5 * 60_000,
  });
  const alertsDisabled = features?.alerts === false;

  const { data: envs } = useQuery({
    queryKey: ['environments'],
    queryFn: () => listEnvironments(),
    staleTime: 60_000,
  });

  const rulesQuery = useQuery({
    queryKey: ['alert-rules', selectedEnv],
    queryFn: () => listAlertRules(selectedEnv === ALL_ENVS ? undefined : { env: selectedEnv }),
    enabled: !!features?.alerts,
    staleTime: 30_000,
  });

  // Unfiltered list, shared with NodeDetailPage. Serves the channel lock
  // below (non-superusers) and, for anyone who can write, the rule →
  // environment lookup the acknowledgement and silence forms rely on.
  const { data: allRules } = useQuery({
    queryKey: ['alert-rules', 'all'],
    queryFn: () => listAlertRules(),
    enabled:
      !!features?.alerts && canWrite && (!superuser || tab === 'history' || tab === 'suppressions'),
    staleTime: 30_000,
  });

  const channelsQuery = useQuery({
    queryKey: ['alert-channels', selectedEnv],
    queryFn: () => listAlertChannels(selectedEnv === ALL_ENVS ? undefined : { env: selectedEnv }),
    enabled: !!features?.alerts,
    staleTime: 30_000,
  });

  const { data: channelTypes } = useQuery({
    queryKey: ['alert-channel-types'],
    queryFn: () => listAlertChannelTypes(),
    staleTime: 60_000,
    enabled: !!features?.alerts,
  });

  const historyQuery = useQuery({
    queryKey: ['alert-history'],
    queryFn: () => listAlertHistory(100),
    enabled: !!features?.alerts && tab === 'history',
    staleTime: 15_000,
  });

  // Both lists are refreshed by the live "suppressions" change event, which
  // invalidates these keys by prefix (see lib/live-updates).
  const silencesQuery = useQuery({
    queryKey: ['alert-silences', selectedEnv],
    queryFn: () => listAlertSilences(selectedEnv === ALL_ENVS ? undefined : { env: selectedEnv }),
    enabled: !!features?.alerts && tab === 'suppressions',
    staleTime: 15_000,
  });

  const acknowledgementsQuery = useQuery({
    queryKey: ['alert-acknowledgements', selectedEnv],
    queryFn: () =>
      listAlertAcknowledgements(selectedEnv === ALL_ENVS ? undefined : { env: selectedEnv }),
    enabled: !!features?.alerts && tab === 'suppressions',
    staleTime: 15_000,
  });

  // Tag names for the scope column come with the silence rows; the picker
  // in the silence editor needs the tags list itself, which not every
  // alert admin can read (it takes the read-only-admin role).
  const { data: allTags, isError: tagsUnavailable } = useQuery({
    queryKey: ['all-tags'],
    queryFn: () => listAllTags(),
    enabled: silenceModal,
    staleTime: 60_000,
    retry: false,
  });

  const invalidate = (keys: string[]) => {
    for (const key of keys) void qc.invalidateQueries({ queryKey: [key] });
  };

  const deleteRuleMutation = useMutation({
    mutationFn: (id: number) => deleteAlertRule(id),
    onSuccess: () => invalidate(['alert-rules']),
    onError: (e) => {
      if (e instanceof AuthError) {
        void navigate({ to: '/login' });
        return;
      }
      setApplyErr(e instanceof Error ? e.message : 'Delete failed');
    },
  });

  const deleteChannelMutation = useMutation({
    mutationFn: (id: number) => deleteAlertChannel(id),
    onSuccess: () => invalidate(['alert-channels']),
    onError: (e) => {
      if (e instanceof AuthError) {
        void navigate({ to: '/login' });
        return;
      }
      setApplyErr(e instanceof Error ? e.message : 'Delete failed');
    },
  });

  const onSuppressMutationError = (e: unknown) => {
    if (e instanceof AuthError) {
      void navigate({ to: '/login' });
      return;
    }
    setApplyErr(e instanceof Error ? e.message : 'Update failed');
  };
  const deleteSilenceMutation = useMutation({
    mutationFn: (id: number) => deleteAlertSilence(id),
    onSuccess: () => invalidate(['alert-silences']),
    onError: onSuppressMutationError,
  });
  const deleteAcknowledgementMutation = useMutation({
    mutationFn: (id: number) => deleteAlertAcknowledgement(id),
    onSuccess: () => invalidate(['alert-acknowledgements']),
    onError: onSuppressMutationError,
  });

  // Stop the reload poll when the page unmounts.
  const reloadPollRef = useRef<ReturnType<typeof setInterval>>(undefined);
  useEffect(() => () => clearInterval(reloadPollRef.current), []);

  const applyMutation = useMutation({
    mutationFn: () => applyAlerts(),
    onSuccess: (resp) => {
      setApplyErr(null);
      if (!resp.command) {
        setReloadCommandID(undefined);
        setReloading(false);
        setApplyFlash(true);
        setTimeout(() => setApplyFlash(false), 3000);
        return;
      }
      setReloadCommandID(resp.command.command_id);
      setReloading(true);
      clearInterval(reloadPollRef.current);
      const poll = setInterval(() => {
        getServiceCommand(resp.command!.command_id)
          .then((cmd) => {
            if (cmd.status !== 'pending') {
              clearInterval(poll);
              setReloadCommandID(undefined);
              setReloading(false);
              setApplyFlash(true);
              setTimeout(() => setApplyFlash(false), 3000);
            }
          })
          .catch(() => {
            clearInterval(poll);
            setReloadCommandID(undefined);
            setReloading(false);
          });
      }, 1500);
      reloadPollRef.current = poll;
    },
    onError: (e: unknown) => {
      setApplyErr(e instanceof Error ? e.message : String(e));
    },
  });

  // Memoized data BEFORE any early return (React rules of hooks —
  // early returns must not skip hook calls).
  const rules = useMemo(
    () => [...(rulesQuery.data ?? [])].sort((a, b) => a.name.localeCompare(b.name)),
    [rulesQuery.data],
  );
  const channels = useMemo(
    () => [...(channelsQuery.data ?? [])].sort((a, b) => a.name.localeCompare(b.name)),
    [channelsQuery.data],
  );
  const history = historyQuery.data ?? [];
  const alertEventEnv = selectedEnv > 0 ? envs?.find((e) => e.id === selectedEnv)?.uuid : 'all';
  useAlertUpdates(features?.alerts ? alertEventEnv : undefined);
  const refreshReloadCommand = useCallback(() => {
    if (!reloadCommandID) return;
    getServiceCommand(reloadCommandID)
      .then((cmd) => {
        if (cmd.status !== 'pending') {
          setReloadCommandID(undefined);
          setReloading(false);
          setApplyFlash(true);
          setTimeout(() => setApplyFlash(false), 3000);
        }
      })
      .catch(() => undefined);
  }, [reloadCommandID]);
  useServiceCommandUpdates(reloadCommandID, refreshReloadCommand);
  const envUuidOf = (id: number) => (id > 0 ? envs?.find((e) => e.id === id)?.uuid : undefined);
  // Server checks alert admin first, then the log-content gate.
  const canEditRule = (rule: AlertRule) =>
    canWrite &&
    (LOG_CONTENT_SOURCES.has(rule.source) ? canLogContentRule(me, envUuidOf(rule.environment_id)) : true);
  // Channels that any log-content rule (in any env) sends to stay superuser-only, like on the
  // server; until that list loads, treat every channel as locked.
  const logContentChannelIDs = useMemo(
    () =>
      allRules &&
      new Set(allRules.filter((r) => LOG_CONTENT_SOURCES.has(r.source)).flatMap((r) => r.channel_ids)),
    [allRules],
  );
  const canEditChannel = (id: number) =>
    superuser || (canWrite && !!logContentChannelIDs && !logContentChannelIDs.has(id));
  const envName = (id: number) =>
    id === GLOBAL_ENV_ID ? 'Global' : (envs?.find((e) => e.id === id)?.name ?? `env ${id}`);
  // Rule lookups for the suppression tables and forms prefer the unfiltered
  // list, so a rule is still named when the env filter would hide it.
  const ruleName = (id: number) => (allRules ?? rules).find((r) => r.id === id)?.name ?? `#${id}`;
  // A hit carries the environment it fired in, but a History row only names
  // it; the acknowledgement is scoped through the rule's own environment
  // (0 for a global rule, which then matches every environment).
  const ruleEnvironmentID = (id: number) =>
    (allRules ?? rules).find((r) => r.id === id)?.environment_id ?? GLOBAL_ENV_ID;

  // Early returns AFTER all hooks (React rules of hooks).
  if (
    (rulesQuery.isError && rulesQuery.error instanceof AuthError) ||
    (channelsQuery.isError && channelsQuery.error instanceof AuthError)
  ) {
    void navigate({ to: '/login' });
    return null;
  }

  if (me && !canSeePage(me, 'alerts')) {
    return (
      <div className="p-6 text-sm text-[color:var(--text-2)]">You don't have access to this page.</div>
    );
  }

  if (alertsDisabled) {
    return <FeatureDisabledShell />;
  }

  return (
    <div className="flex flex-col h-full min-h-0">
      {/* Sticky header */}
      <div className="flex items-center gap-3 px-4 py-3 border-b border-[color:var(--border)] flex-wrap">
        <h1 className="font-display text-lg font-semibold text-[color:var(--text-1)] mr-2">
          {t('pageTitle.alerts')}
        </h1>
        <p className="text-xs text-[color:var(--text-3)]">
          Rules match ingested logs and node state; channels deliver the
          notifications. Global rules apply to every environment.
        </p>
        <div className="ml-auto flex items-center gap-2">
          {/* The Suppressions tab carries its own per-section "New" buttons. */}
          {canWrite && tab !== 'suppressions' && (
            <Button
              type="button"
              onClick={() =>
                tab === 'channels'
                  ? setChannelModal({ kind: 'create' })
                  : setRuleModal({ kind: 'create' })
              }
            >
              {tab === 'channels' ? t('alertsPage.newChannel') : t('alertsPage.newRule')}
            </Button>
          )}
          {canWrite && (
            <button
            type="button"
            disabled={reloading}
            title={t('alertsPage.hotReload')}
            onClick={() => {
              setApplyErr(null);
              applyMutation.mutate();
            }}
            className={cn(
              'px-3 py-1 text-xs font-medium rounded transition-colors',
              reloading
                ? 'bg-[color:var(--bg-3)] text-[color:var(--text-3)]'
                : 'bg-[rgba(var(--warning-r),var(--warning-g),var(--warning-b),0.12)] text-[color:var(--warning)] hover:bg-[rgba(var(--warning-r),var(--warning-g),var(--warning-b),0.2)]',
              'disabled:opacity-50 disabled:cursor-not-allowed',
            )}
          >
            {reloading
              ? 'Reloading…'
              : applyFlash
                ? 'Reload triggered ✓'
                : 'Apply changes'}
          </button>
          )}
        </div>
      </div>

      {applyErr && (
        <div
          role="alert"
          className="px-4 py-2 text-xs text-[color:var(--danger)] bg-[rgba(var(--danger-r),var(--danger-g),var(--danger-b),0.08)] border-b border-[color:var(--danger)]/30"
        >
          {applyErr}
        </div>
      )}

      {/* Tabs + env selector */}
      <div className="flex items-center gap-4 px-4 py-2 border-b border-[color:var(--border)] text-xs">
        <div role="tablist" aria-label={t('alertsPage.sections')} className="flex items-center gap-1">
          {(['rules', 'channels', 'history', 'suppressions'] as const).map((tabKey) => (
            <button
              key={tabKey}
              role="tab"
              aria-selected={tab === tabKey}
              type="button"
              onClick={() => setTab(tabKey)}
              className={cn(
                'px-3 py-1.5 rounded-md font-medium capitalize transition-colors',
                tab === tabKey
                  ? 'bg-[color:var(--bg-3)] text-[color:var(--text-1)]'
                  : 'text-[color:var(--text-3)] hover:text-[color:var(--text-2)] hover:bg-[color:var(--bg-2)]',
              )}
            >
              {tabKey === 'rules'
                ? t('alertsPage.rulesTab')
                : tabKey === 'channels'
                  ? t('alertsPage.channelsTab')
                  : tabKey === 'history'
                    ? t('alertsPage.historyTab')
                    : t('alertsPage.suppressionsTab')}
            </button>
          ))}
        </div>
        {/* Tabs render localized labels (e.g. "Channels"), which can collide
            with same-named table headers in text-based test queries; tests
            should select tabs by role, not text. */}
        {tab !== 'history' && (
          <div className="ml-auto flex items-center gap-2">
            <label htmlFor="alerts-env" className="text-[color:var(--text-2)] font-semibold">
              {t('commonExt.environment')}
            </label>
            <select
              id="alerts-env"
              value={selectedEnv}
              onChange={(e) => setSelectedEnv(Number(e.target.value))}
              aria-label={t('alertsPage.envSelect')}
              className={cn(
                'px-2 py-1 rounded tabular-nums',
                'bg-[color:var(--bg-3)] border border-[color:var(--border)] text-[color:var(--text-1)]',
                'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
              )}
            >
              <option value={ALL_ENVS}>{t('alertsPage.allEnvironments')}</option>
              <option value={GLOBAL_ENV_ID}>{t('alertsPage.globalOnly')}</option>
              {envs?.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.name}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {/* Content */}
      <div className="flex-1 overflow-auto min-h-0">
        {tab === 'rules' && (
          <RulesTable
            rules={rules}
            loading={rulesQuery.isLoading}
            envName={envName}
            channels={channels}
            canEdit={canEditRule}
            onEdit={(rule) => setRuleModal({ kind: 'edit', rule })}
            onDelete={(id) => deleteRuleMutation.mutate(id)}
          />
        )}
        {tab === 'channels' && (
          <ChannelsTable
            channels={channels}
            types={channelTypes ?? []}
            loading={channelsQuery.isLoading}
            envName={envName}
            canEdit={(c) => canEditChannel(c.id)}
            onEdit={(channel) => setChannelModal({ kind: 'edit', channel })}
            onDelete={(id) => deleteChannelMutation.mutate(id)}
          />
        )}
        {tab === 'history' && (
          <HistoryTable
            entries={history}
            loading={historyQuery.isLoading}
            canWrite={canWrite}
            onAcknowledge={(entry) =>
              setAckModal({
                kind: 'create',
                preset: {
                  rule_id: entry.rule_id,
                  environment_id: ruleEnvironmentID(entry.rule_id),
                  node_uuid: entry.node_uuid || undefined,
                  entity: entry.entity || undefined,
                },
              })
            }
          />
        )}
        {tab === 'suppressions' && (
          <SuppressionsTab
            silences={silencesQuery.data ?? []}
            acknowledgements={acknowledgementsQuery.data ?? []}
            loading={silencesQuery.isLoading || acknowledgementsQuery.isLoading}
            envName={envName}
            ruleName={ruleName}
            canWrite={canWrite}
            onNewSilence={() => setSilenceModal(true)}
            onNewAcknowledgement={() => setAckModal({ kind: 'create' })}
            onRevokeSilence={(id) => deleteSilenceMutation.mutate(id)}
            onClearAcknowledgement={(id) => deleteAcknowledgementMutation.mutate(id)}
          />
        )}
      </div>

      {/* Modals */}
      {ruleModal.kind !== 'closed' && (
        <RuleEditorModal
          mode={ruleModal}
          envs={envs ?? []}
          channels={channels}
          vulnsEnabled={features?.vulnerabilities === true}
          baselinesEnabled={features?.baselines === true}
          santaEnabled={features?.santa === true}
          canLogContent={(id) => canLogContentRule(me, envUuidOf(id))}
          onClose={() => setRuleModal({ kind: 'closed' })}
          onSaved={() => {
            setRuleModal({ kind: 'closed' });
            invalidate(['alert-rules']);
          }}
        />
      )}
      {channelModal.kind !== 'closed' && (
        <ChannelEditorModal
          mode={channelModal}
          types={channelTypes ?? []}
          canTest={channelModal.kind === 'edit' ? canEditChannel(channelModal.channel.id) : canWrite}
          onClose={() => setChannelModal({ kind: 'closed' })}
          onSaved={() => {
            setChannelModal({ kind: 'closed' });
            invalidate(['alert-channels']);
          }}
        />
      )}
      {silenceModal && (
        <SilenceEditorModal
          rules={allRules ?? rules}
          envs={envs ?? []}
          envName={envName}
          tags={allTags ?? []}
          tagsUnavailable={tagsUnavailable}
          onClose={() => setSilenceModal(false)}
          onSaved={() => {
            setSilenceModal(false);
            invalidate(['alert-silences']);
          }}
        />
      )}
      {ackModal.kind !== 'closed' && (
        <AcknowledgementEditorModal
          rules={allRules ?? rules}
          envs={envs ?? []}
          envName={envName}
          preset={ackModal.preset}
          onClose={() => setAckModal({ kind: 'closed' })}
          onSaved={() => {
            setAckModal({ kind: 'closed' });
            invalidate(['alert-acknowledgements']);
          }}
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Disabled shell
// ---------------------------------------------------------------------------

function FeatureDisabledShell() {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col h-full min-h-0">
      <div className="flex items-center gap-3 px-4 py-3 border-b border-[color:var(--border)] flex-wrap">
        <h1 className="font-display text-lg font-semibold text-[color:var(--text-1)] mr-2">
          {t('pageTitle.alerts')}
        </h1>
        <p className="text-xs text-[color:var(--text-3)]">
          {t('alertsPage.superAdminView')}
        </p>
      </div>
      <div className="flex-1 overflow-auto min-h-0">
        <EmptyState
          icon={
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <path d="M18 8a6 6 0 00-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
              <path d="M13.7 21a2 2 0 01-3.4 0" />
            </svg>
          }
          title={t('alertsPage.disabled')}
          description={
            'osctrl-api runs with service.alertsEnabled = false, so the alerting subsystem is fully inert: no alert tables, no rule evaluation in osctrl-tls, and no /api/v1/alerts endpoints. Set alertsEnabled: true and restart osctrl-api and osctrl-tls to manage alerts here.'
          }
        />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

// Grid templates are shared between each table's header and its rows so the
// two can never drift out of alignment.
const RULES_GRID =
  'grid grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_minmax(0,1fr)_minmax(0,1.2fr)_110px_minmax(0,1fr)_120px] items-center gap-3 px-4';
const CHANNELS_GRID =
  'grid grid-cols-[minmax(0,1.2fr)_minmax(0,0.8fr)_minmax(0,2fr)_120px] items-center gap-3 px-4';

// Column titles, in the same style as the <th> rows on the other admin
// pages. The last column holds the status badge and row actions, so it is
// right-aligned to match.
function TableHeader({ grid, columns }: { grid: string; columns: React.ReactNode[] }) {
  return (
    <div
      className={cn(
        grid,
        'sticky top-0 z-10 py-2 bg-[color:var(--bg-2)]',
        'text-xs font-medium uppercase tracking-wide text-[color:var(--text-2)]',
      )}
    >
      {columns.map((label, i) => (
        <div key={i} className={cn('truncate', i === columns.length - 1 && 'text-right')}>
          {label || '\u200b'}
        </div>
      ))}
    </div>
  );
}

function RulesTable({
  rules,
  loading,
  envName,
  channels,
  canEdit,
  onEdit,
  onDelete,
}: {
  rules: AlertRule[];
  loading: boolean;
  envName: (id: number) => string;
  channels: AlertChannel[];
  canEdit: (rule: AlertRule) => boolean;
  onEdit: (rule: AlertRule) => void;
  onDelete: (id: number) => void;
}) {
  const { t } = useTranslation();
  if (loading) {
    return (
      <div className="divide-y divide-[color:var(--border)]">
        {Array.from({ length: 4 }).map((_, i) => (
          <SkeletonRow key={i} cells={7} />
        ))}
      </div>
    );
  }
  if (rules.length === 0) {
    return (
      <EmptyState
        icon={<RuleIcon />}
        title={t('alertsPage.noRules')}
        description="Rules match ingested logs and node state. Create one to start alerting — global rules apply to every environment."
      />
    );
  }
  const channelName = (id: number) =>
    channels.find((c) => c.id === id)?.name ?? `#${id}`;
  return (
    <div className="divide-y divide-[color:var(--border)]">
      <TableHeader
        grid={RULES_GRID}
        columns={[
          t('alertsPage.colRule'),
          t('alertsPage.colSource'),
          t('alertsPage.colMatch'),
          t('alertsPage.colPattern'),
          t('alertsPage.colCooldown'),
          t('alertsPage.channelsTab'),
          t('commonExt.status'),
        ]}
      />
      {rules.map((rule) => (
        <div
          key={rule.id}
          className={cn(RULES_GRID, 'py-2.5 text-sm hover:bg-[color:var(--bg-2)] transition-colors')}
        >
          <div className="min-w-0">
            <div className="font-medium text-[color:var(--text-1)] truncate">{rule.name}</div>
            <div className="text-xs text-[color:var(--text-3)] truncate">
              {envName(rule.environment_id)}
            </div>
          </div>
          <div className="text-xs text-[color:var(--text-2)] truncate">
            {sourceLabel(t, rule.source)}
            {rule.node_uuid && (
              <span
                title={`Scoped to node ${rule.node_uuid}`}
                className="ml-1.5 inline-block max-w-[110px] truncate align-middle rounded bg-[color:var(--bg-3)] border border-[color:var(--border)] px-1 py-px font-mono text-[10px] text-[color:var(--text-3)]"
              >
                {rule.node_uuid}
              </span>
            )}
            {rule.group_by && rule.group_by !== 'detail' && (
              <span
                title={`Grouped by ${rule.group_by}`}
                className="ml-1.5 inline-block align-middle rounded bg-[color:var(--bg-3)] border border-[color:var(--border)] px-1 py-px font-mono text-[10px] text-[color:var(--text-3)]"
              >
                group: {rule.group_by}
              </span>
            )}
          </div>
          <div className="text-xs text-[color:var(--text-2)] truncate">
            {rule.source === 'vuln_finding'
              ? vulnThresholdLabel(rule.vuln_min_severity)
              : PATTERN_SOURCES.has(rule.source)
                ? `${rule.match_type}${rule.match_field ? ` · ${rule.match_field}` : ' · any field'}`
                : '—'}
          </div>
          <div className="text-xs text-[color:var(--text-2)] truncate font-mono">
            {rule.source === 'baseline_drift'
              ? rule.match_value || 'Every baseline'
              : PATTERN_SOURCES.has(rule.source)
                ? rule.match_value
                : '—'}
          </div>
          <div className="text-xs text-[color:var(--text-3)] tabular-nums">
            {rule.cooldown_minutes > 0 ? `${rule.cooldown_minutes}m` : 'default'}
            {rule.digest_minutes > 0 && (
              <span className="ml-1" title={`Digest window: ${rule.digest_minutes} minutes`}>
                · digest {rule.digest_minutes}m
              </span>
            )}
          </div>
          <div className="text-xs text-[color:var(--text-2)] truncate">
            {rule.channel_ids.length > 0
              ? rule.channel_ids.map(channelName).join(', ')
              : <span className="text-[color:var(--text-3)]">none</span>}
          </div>
          <div className="flex items-center justify-end gap-2">
            <StatusBadge variant={rule.enabled ? 'success' : 'dim'} label={rule.enabled ? 'Enabled' : 'Disabled'} />
            {canEdit(rule) && (
              <>
            <button
              type="button"
              onClick={() => onEdit(rule)}
              className="text-xs text-[color:var(--text-3)] hover:text-[color:var(--text-1)] px-1.5 py-0.5 rounded hover:bg-[color:var(--bg-3)]"
            >
              Edit
            </button>
            <button
              type="button"
              onClick={() => onDelete(rule.id)}
              className="text-xs text-[color:var(--text-3)] hover:text-[color:var(--danger)] px-1.5 py-0.5 rounded hover:bg-[color:var(--bg-3)]"
            >
              Delete
            </button>
              </>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}

function ChannelsTable({
  channels,
  types,
  loading,
  envName,
  canEdit,
  onEdit,
  onDelete,
}: {
  channels: AlertChannel[];
  types: AlertChannelTypeSpec[];
  loading: boolean;
  envName: (id: number) => string;
  canEdit: (channel: AlertChannel) => boolean;
  onEdit: (channel: AlertChannel) => void;
  onDelete: (id: number) => void;
}) {
  const { t } = useTranslation();
  if (loading) {
    return (
      <div className="divide-y divide-[color:var(--border)]">
        {Array.from({ length: 3 }).map((_, i) => (
          <SkeletonRow key={i} cells={4} />
        ))}
      </div>
    );
  }
  if (channels.length === 0) {
    return (
      <EmptyState
        icon={<BellIcon />}
        title={t('alertsPage.noChannels')}
        description={t('alertsPage.channelsHint')}
      />
    );
  }
  const description = (type: string) =>
    types.find((t) => t.type === type)?.description ?? '';
  return (
    <div className="divide-y divide-[color:var(--border)]">
      <TableHeader
        grid={CHANNELS_GRID}
        columns={[
          t('alertsPage.colChannel'),
          t('commonExt.type'),
          t('alertsPage.colDescription'),
          t('commonExt.status'),
        ]}
      />
      {channels.map((channel) => (
        <div
          key={channel.id}
          className={cn(CHANNELS_GRID, 'py-2.5 text-sm hover:bg-[color:var(--bg-2)] transition-colors')}
        >
          <div className="min-w-0">
            <div className="font-medium text-[color:var(--text-1)] truncate">{channel.name}</div>
            <div className="text-xs text-[color:var(--text-3)] truncate">
              {envName(channel.environment_id)}
            </div>
          </div>
          <div className="text-xs text-[color:var(--text-2)] truncate">{channel.type}</div>
          <div className="text-xs text-[color:var(--text-3)] truncate">
            {description(channel.type)}
          </div>
          <div className="flex items-center justify-end gap-2">
            <StatusBadge variant={channel.enabled ? 'success' : 'dim'} label={channel.enabled ? 'Enabled' : 'Disabled'} />
            {canEdit(channel) && (
              <>
            <button
              type="button"
              onClick={() => onEdit(channel)}
              className="text-xs text-[color:var(--text-3)] hover:text-[color:var(--text-1)] px-1.5 py-0.5 rounded hover:bg-[color:var(--bg-3)]"
            >
              Edit
            </button>
            <button
              type="button"
              onClick={() => onDelete(channel.id)}
              className="text-xs text-[color:var(--text-3)] hover:text-[color:var(--danger)] px-1.5 py-0.5 rounded hover:bg-[color:var(--bg-3)]"
            >
              Delete
            </button>
              </>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}

// Shared by the History header and rows. The last column holds the
// "Acknowledge" action; muted rows have none and leave it empty.
const HISTORY_GRID =
  'grid grid-cols-[110px_minmax(0,1fr)_minmax(0,1.1fr)_minmax(0,1.4fr)_minmax(0,2fr)_120px] items-center gap-3 px-4';

function HistoryTable({
  entries,
  loading,
  canWrite,
  onAcknowledge,
}: {
  entries: AlertHistoryEntry[];
  loading: boolean;
  /** Presentation only; the API enforces the alert-admin role. */
  canWrite: boolean;
  onAcknowledge: (entry: AlertHistoryEntry) => void;
}) {
  const { t } = useTranslation();
  if (loading) {
    return (
      <div className="divide-y divide-[color:var(--border)]">
        {Array.from({ length: 6 }).map((_, i) => (
          <SkeletonRow key={i} cells={6} />
        ))}
      </div>
    );
  }
  if (entries.length === 0) {
    return (
      <EmptyState
        icon={<BellIcon />}
        title={t('alertsPage.noHistory')}
        description={t('alertsPage.historyHint')}
      />
    );
  }
  const outcomeOf = (entry: AlertHistoryEntry) => {
    if (entry.outcome === ALERT_OUTCOME_ACKNOWLEDGED) {
      return { variant: 'info' as const, label: t('alertsPage.outcomeAcknowledged') };
    }
    if (entry.outcome === ALERT_OUTCOME_SILENCED) {
      return { variant: 'dim' as const, label: t('alertsPage.outcomeSilenced') };
    }
    return null;
  };
  return (
    <div className="divide-y divide-[color:var(--border)]">
      <TableHeader
        grid={HISTORY_GRID}
        columns={[
          '',
          t('alertsPage.colRule'),
          t('alertsPage.colChannel'),
          t('commonExt.node'),
          t('alertsPage.colDescription'),
          '',
        ]}
      />
      {entries.map((entry) => {
        const muted = outcomeOf(entry);
        return (
          <div
            key={entry.id}
            className={cn(HISTORY_GRID, 'py-2.5 text-sm hover:bg-[color:var(--bg-2)] transition-colors')}
          >
            <div className="text-xs text-[color:var(--text-3)] tabular-nums">
              {formatRelative(entry.created_at)}
            </div>
            <div className="text-xs text-[color:var(--text-2)] truncate">
              {entry.rule_name}
              {!!entry.digest_count && entry.digest_count > 0 && (
                <span
                  className="ml-1.5 inline-block align-middle rounded bg-[color:var(--bg-3)] border border-[color:var(--border)] px-1 py-px font-mono text-[10px] text-[color:var(--text-3)]"
                  title={`Digest of ${entry.digest_count} matches over ${entry.digest_minutes ?? 0}m`}
                >
                  digest ×{entry.digest_count}
                </span>
              )}
            </div>
            {muted ? (
              <div
                className="min-w-0 text-xs text-[color:var(--text-3)] truncate"
                title={muted.label}
              >
                <StatusBadge variant={muted.variant} label={muted.label} />
                {entry.suppressed_by && <span className="ml-1.5">· {entry.suppressed_by}</span>}
              </div>
            ) : (
              <div className="text-xs text-[color:var(--text-2)] truncate">
                {entry.channel_name || '—'}
              </div>
            )}
            <div className="text-xs text-[color:var(--text-3)] truncate font-mono">
              {entry.node_uuid || entry.entity}
            </div>
            <div className="text-xs text-[color:var(--text-3)] truncate" title={entry.detail}>
              {entry.detail}
            </div>
            <div className="flex justify-end">
              {canWrite && entry.rule_id > 0 && (
                <button
                  type="button"
                  onClick={() => onAcknowledge(entry)}
                  className="text-xs text-[color:var(--text-3)] hover:text-[color:var(--text-1)] px-1.5 py-0.5 rounded hover:bg-[color:var(--bg-3)]"
                >
                  {t('alertsPage.acknowledge')}
                </button>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Rule editor modal
// ---------------------------------------------------------------------------

function RuleEditorModal({
  mode,
  envs,
  channels,
  vulnsEnabled,
  baselinesEnabled,
  santaEnabled,
  canLogContent,
  onClose,
  onSaved,
}: {
  mode: RuleModalMode;
  envs: { id: number; name: string }[];
  channels: AlertChannel[];
  vulnsEnabled: boolean;
  baselinesEnabled: boolean;
  santaEnabled: boolean;
  canLogContent: (envID: number) => boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useTranslation();
  const existing = mode.kind === 'edit' ? mode.rule : null;
  const [name, setName] = useState(existing?.name ?? '');
  const [envID, setEnvID] = useState<number>(existing?.environment_id ?? GLOBAL_ENV_ID);
  const [rawSource, setSource] = useState(existing?.source ?? 'result_log');
  const [matchType, setMatchType] = useState(existing?.match_type ?? 'substring');
  const [matchField, setMatchField] = useState(existing?.match_field ?? '');
  const [matchValue, setMatchValue] = useState(existing?.match_value ?? '');
  const [statusSeverity, setStatusSeverity] = useState(existing?.status_severity || 'any');
  const [vulnMin, setVulnMin] = useState(existing?.vuln_min_severity || 'high');
  // The vulnerability source is offered only while the feature is on;
  // an existing vulnerability rule stays editable either way.
  const sourceOptions = RULE_SOURCES.filter(
    (s) =>
      (s.value !== 'vuln_finding' || vulnsEnabled || existing?.source === 'vuln_finding') &&
      (s.value !== 'baseline_drift' || baselinesEnabled || existing?.source === 'baseline_drift') &&
      (!s.value.startsWith('santa_') || santaEnabled || existing?.source === s.value) &&
      // Log-content sources need superuser or full query tier in the rule's environment.
      (!LOG_CONTENT_SOURCES.has(s.value) || canLogContent(envID)),
  );
  // A source this form does not offer (added by a newer API) is kept as is,
  // with its match fields: falling back would silently turn the rule into another.
  const unknownSource = existing && !RULE_SOURCES.some((s) => s.value === existing.source) ? existing.source : null;
  // The state may hold a source the current env no longer allows; fall back to the first offered one.
  const source =
    unknownSource ?? (sourceOptions.some((s) => s.value === rawSource) ? rawSource : sourceOptions[0].value);
  // Name suggestions for drift rules; free text still works (env-wide rules, other envs).
  const baselineEnv = envs.find((e) => e.id === envID)?.name;
  const { data: envBaselines } = useQuery({
    queryKey: ['baselines', baselineEnv],
    queryFn: () => listBaselines(baselineEnv!),
    enabled: source === 'baseline_drift' && !!baselineEnv,
    staleTime: 30_000,
  });
  const baselineNames = (envBaselines ?? []).map((b) => b.name);
  const [cooldown, setCooldown] = useState(existing?.cooldown_minutes ?? 0);
  const [groupBy, setGroupBy] = useState(existing?.group_by || 'detail');
  const [digestMinutes, setDigestMinutes] = useState(existing?.digest_minutes ?? 0);
  const [channelIDs, setChannelIDs] = useState<number[]>(existing?.channel_ids ?? []);
  const nodeScope = existing?.node_uuid ?? '';
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const [err, setErr] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: (body: AlertRuleRequest) =>
      existing ? updateAlertRule(existing.id, body) : createAlertRule(body),
    onSuccess: onSaved,
    onError: (e) => {
      if (e instanceof AuthError) return;
      setErr(e instanceof Error ? e.message : 'Save failed');
    },
  });

  const inputClass = cn(
    'w-full px-3 py-2 text-sm rounded-md border border-[color:var(--border)]',
    'bg-[color:var(--bg-3)] text-[color:var(--text-1)] tabular-nums',
    'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
  );
  const needsPattern = PATTERN_SOURCES.has(source);
  // A status-log rule with a severity floor is complete without a pattern:
  // "every error line" is the whole rule. Result/query rules still need
  // one — an empty pattern there matches every row that lands.
  const patternOptional = source === 'status_log' && statusSeverity !== 'any';
  const sourceDef = RULE_SOURCES.find((s) => s.value === source);

  const applyPreset = (preset: (typeof RULE_PRESETS)[number]) => {
    setErr(null);
    if (!name.trim()) setName(preset.name);
    setSource(preset.fields.source);
    setStatusSeverity(preset.fields.status_severity);
    setMatchType(preset.fields.match_type);
    setMatchField(preset.fields.match_field);
    setMatchValue(preset.fields.match_value);
  };

  const submit = () => {
    if (!name.trim()) {
      setErr('Name is required');
      return;
    }
    if (needsPattern && !patternOptional && !matchValue.trim()) {
      setErr('Match value is required for pattern sources');
      return;
    }
    mutation.mutate({
      name: name.trim(),
      environment_id: envID,
      source,
      node_uuid: nodeScope || undefined,
      match_type: needsPattern || unknownSource ? matchType : 'substring',
      match_field: needsPattern || unknownSource ? matchField : '',
      match_value: source === 'baseline_drift' ? matchValue.trim() : needsPattern || unknownSource ? matchValue : '',
      status_severity: source === 'status_log' ? statusSeverity : 'any',
      vuln_min_severity: source === 'vuln_finding' ? vulnMin : undefined,
      cooldown_minutes: cooldown,
      group_by: groupBy,
      digest_minutes: digestMinutes,
      channel_ids: channelIDs,
      enabled,
    });
  };

  return (
    <ModalShell
      title={existing ? `Edit ${existing.name}` : 'New alert rule'}
      titleId="alert-rule-editor-title"
      onClose={onClose}
      bodyClassName="max-h-[70vh] overflow-y-auto"
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
        className="space-y-4"
      >
        {!existing && (
          <div>
            <span className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              Start from a premade rule
            </span>
            <div className="flex flex-wrap gap-2">
              {RULE_PRESETS.filter((p) => sourceOptions.some((s) => s.value === p.fields.source)).map((preset) => (
                <Button
                  key={preset.label}
                  type="button"
                  variant="ghost"
                  size="sm"
                  title={preset.help}
                  onClick={() => applyPreset(preset)}
                >
                  {preset.label}
                </Button>
              ))}
            </div>
          </div>
        )}

        <div>
          <label htmlFor="rule-name" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            Name
          </label>
          <input
            id="rule-name"
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('alertsPage.namePlaceholder')}
            className={inputClass}
          />
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor="rule-env" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              Environment
            </label>
            <select
              id="rule-env"
              value={envID}
              onChange={(e) => setEnvID(Number(e.target.value))}
              className={inputClass}
            >
              <option value={GLOBAL_ENV_ID}>Global (all environments)</option>
              {envs.map((e) => (
                <option key={e.id} value={e.id}>
                  {e.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="rule-source" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              {t('alertsPage.colSource')}
            </label>
            <select
              id="rule-source"
              value={source}
              onChange={(e) => setSource(e.target.value)}
              disabled={unknownSource !== null}
              className={inputClass}
            >
              {unknownSource && <option value={unknownSource}>{unknownSource}</option>}
              {sourceOptions.map((s) => (
                <option key={s.value} value={s.value}>
                  {t(`alertsPage.sources.${s.value}`)}
                </option>
              ))}
            </select>
            {sourceDef && (
              <p className="mt-1 text-xs text-[color:var(--text-3)]">
                {t(`alertsPage.sourcesHelp.${sourceDef.value}`)}
                {'fields' in sourceDef && (
                  <>
                    {' '}{t('alertsPage.sourceFields')}: <span className="font-mono">{sourceDef.fields}</span>
                  </>
                )}
              </p>
            )}
          </div>
        </div>

        {needsPattern && (
          <>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="rule-match-type" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
                  Match type
                </label>
                <select
                  id="rule-match-type"
                  value={matchType}
                  onChange={(e) => setMatchType(e.target.value)}
                  className={inputClass}
                >
                  <option value="substring">{t('alertsPage.substring')}</option>
                  <option value="regex">{t('alertsPage.regex')}</option>
                </select>
              </div>
              <div>
                <label htmlFor="rule-match-field" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
                  Field <span className="font-normal text-[color:var(--text-3)]">(empty = any)</span>
                </label>
                <input
                  id="rule-match-field"
                  type="text"
                  value={matchField}
                  onChange={(e) => setMatchField(e.target.value)}
                  placeholder={t('alertsPage.fieldPlaceholder')}
                  className={inputClass}
                />
              </div>
            </div>
            <div>
              <label htmlFor="rule-match-value" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
                Pattern{' '}
                {patternOptional && (
                  <span className="font-normal text-[color:var(--text-3)]">
                    (empty = every line at this severity)
                  </span>
                )}
              </label>
              <input
                id="rule-match-value"
                type="text"
                value={matchValue}
                onChange={(e) => setMatchValue(e.target.value)}
                placeholder={matchType === 'regex' ? '^/etc/(shadow|sudoers)$' : '/etc/sudoers'}
                className={cn(inputClass, 'font-mono')}
              />
            </div>
          </>
        )}

        {source === 'status_log' && (
          <div>
            <label htmlFor="rule-severity" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              Minimum severity
            </label>
            <select
              id="rule-severity"
              value={statusSeverity}
              onChange={(e) => setStatusSeverity(e.target.value)}
              className={inputClass}
            >
              <option value="any">{t('alertsPage.any')}</option>
              <option value="warning">{t('alertsPage.warningAndAbove')}</option>
              <option value="error">{t('alertsPage.errorOnly')}</option>
            </select>
          </div>
        )}

        {source === 'baseline_drift' && (
          <div>
            <label htmlFor="rule-baseline-name" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              Baseline name
            </label>
            <input
              id="rule-baseline-name"
              list="rule-baseline-names"
              value={matchValue}
              maxLength={128}
              onChange={(e) => setMatchValue(e.target.value)}
              placeholder="Every baseline"
              className={inputClass}
            />
            <datalist id="rule-baseline-names">
              {baselineNames.map((n) => <option key={n} value={n} />)}
            </datalist>
            <p className="mt-1 text-xs text-[color:var(--text-3)]">Exact name. Leave empty to alert on every baseline.</p>
          </div>
        )}

        {source === 'vuln_finding' && (
          <div>
            <label htmlFor="rule-vuln-severity" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              Minimum vulnerability severity
            </label>
            <select
              id="rule-vuln-severity"
              value={vulnMin}
              onChange={(e) => setVulnMin(e.target.value)}
              className={inputClass}
            >
              {VULN_THRESHOLDS.map((v) => (
                <option key={v.value} value={v.value}>{v.label}</option>
              ))}
            </select>
          </div>
        )}

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor="rule-cooldown" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              Cooldown (minutes)
            </label>
            <input
              id="rule-cooldown"
              type="number"
              min={0}
              value={cooldown}
              onChange={(e) => setCooldown(Number(e.target.value))}
              className={inputClass}
            />
            <p className="mt-1 text-xs text-[color:var(--text-3)]">
              Suppresses repeat alerts for the same match within the window. 0 uses the default (15m).
            </p>
          </div>
          <div>
            <label htmlFor="rule-group-by" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              Group by
            </label>
            <select
              id="rule-group-by"
              value={groupBy}
              onChange={(e) => setGroupBy(e.target.value)}
              className={inputClass}
            >
              <option value="detail">Match detail (default)</option>
              <option value="entity">Entity</option>
              <option value="node">Node</option>
              <option value="rule">Whole rule</option>
            </select>
            <p className="mt-1 text-xs text-[color:var(--text-3)]">
              Narrows the cooldown and digest keys, so a wider group collapses more hits into one notification.
            </p>
          </div>
          <div>
            <label htmlFor="rule-digest" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              Digest (minutes)
            </label>
            <input
              id="rule-digest"
              type="number"
              min={0}
              max={1440}
              value={digestMinutes}
              onChange={(e) => setDigestMinutes(Number(e.target.value))}
              className={inputClass}
            />
            <p className="mt-1 text-xs text-[color:var(--text-3)]">
              Buffers matches and sends one summarized notification when the window closes; while set it replaces the cooldown. 0 notifies immediately.
            </p>
          </div>
          <fieldset className="flex items-end gap-2 pb-2">
            <label className="flex items-center gap-2 text-xs text-[color:var(--text-1)]">
              <input
                type="checkbox"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                className="rounded border-[color:var(--border)] accent-[color:var(--signal)]"
              />
              <span className="tabular-nums">{t('alertsPage.enabledLabel')}</span>
            </label>
          </fieldset>
        </div>

        <div>
          <span className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            Channels
          </span>
          {channels.length === 0 ? (
            <p className="text-xs text-[color:var(--text-3)]">
              No channels yet — the rule will match but nothing is sent. Create a channel in the Channels tab.
            </p>
          ) : (
            <div className="space-y-1">
              {channels.map((c) => (
                <label key={c.id} className="flex items-center gap-2 text-xs text-[color:var(--text-1)]">
                  <input
                    type="checkbox"
                    checked={channelIDs.includes(c.id)}
                    onChange={(e) => {
                      setChannelIDs((prev) =>
                        e.target.checked ? [...prev, c.id] : prev.filter((id) => id !== c.id),
                      );
                    }}
                    className="rounded border-[color:var(--border)] accent-[color:var(--signal)]"
                  />
                  <span className="tabular-nums">{c.name}</span>
                  <span className="text-[color:var(--text-3)]">({c.type})</span>
                </label>
              ))}
            </div>
          )}
        </div>

        {err && (
          <p role="alert" className="text-xs text-[color:var(--danger)]">
            {err}
          </p>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={mutation.isPending}>
            {mutation.isPending ? 'Saving…' : existing ? 'Save changes' : 'Create rule'}
          </Button>
        </div>
      </form>
    </ModalShell>
  );
}

// ---------------------------------------------------------------------------
// Channel editor modal — registry-driven dynamic form
// ---------------------------------------------------------------------------

function ChannelEditorModal({
  mode,
  types,
  canTest,
  onClose,
  onSaved,
}: {
  mode: ChannelModalMode;
  types: AlertChannelTypeSpec[];
  canTest: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useTranslation();
  const existing = mode.kind === 'edit' ? mode.channel : null;
  const [name, setName] = useState(existing?.name ?? '');
  const [type, setType] = useState(existing?.type ?? 'webhook');
  const [enabled, setEnabled] = useState(existing?.enabled ?? true);
  const [config, setConfig] = useState<Record<string, unknown>>(
    (existing?.config as Record<string, unknown>) ?? {},
  );
  const [err, setErr] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{ ok: boolean; message: string } | null>(null);

  // Reset the config object when the type changes during creation.
  useEffect(() => {
    if (mode.kind === 'create' && !existing) {
      setConfig(applyDefaults(types.find((t) => t.type === type)));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [type]);

  const spec = types.find((t) => t.type === type);

  const mutation = useMutation({
    mutationFn: (body: AlertChannelRequest) =>
      existing ? updateAlertChannel(existing.id, body) : createAlertChannel(body),
    onSuccess: onSaved,
    onError: (e) => {
      if (e instanceof AuthError) return;
      setErr(e instanceof Error ? e.message : 'Save failed');
    },
  });

  // Test delivery uses the form's current values, so a channel can be
  // proven before it is saved. Editing an existing one sends its id too:
  // untouched secrets read back as "***" and the server merges them.
  const testMutation = useMutation({
    mutationFn: () =>
      testAlertChannel({ id: existing?.id, type, config }),
    onSuccess: (res) => {
      setErr(null);
      setTestResult({ ok: true, message: res.message });
    },
    onError: (e) => {
      if (e instanceof AuthError) return;
      setTestResult({ ok: false, message: e instanceof Error ? e.message : 'Test failed' });
    },
  });

  const inputClass = cn(
    'w-full px-3 py-2 text-sm rounded-md border border-[color:var(--border)]',
    'bg-[color:var(--bg-3)] text-[color:var(--text-1)] tabular-nums',
    'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
  );

  const submit = () => {
    if (!name.trim()) {
      setErr('Name is required');
      return;
    }
    mutation.mutate({
      name: name.trim(),
      environment_id: GLOBAL_ENV_ID,
      type,
      enabled,
      config,
    });
  };

  return (
    <ModalShell
      title={existing ? `Edit ${existing.name}` : 'New alert channel'}
      titleId="alert-channel-editor-title"
      onClose={onClose}
      bodyClassName="max-h-[70vh] overflow-y-auto"
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
        className="space-y-4"
      >
        <div>
          <label htmlFor="channel-name" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            Name
          </label>
          <input
            id="channel-name"
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('alertsPage.channelPlaceholder')}
            className={inputClass}
          />
        </div>

        <div>
          <label htmlFor="channel-type" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            Type
          </label>
          <select
            id="channel-type"
            value={type}
            disabled={!!existing}
            onChange={(e) => setType(e.target.value)}
            className={inputClass}
          >
            {types.map((t) => (
              <option key={t.type} value={t.type}>
                {t.type} — {t.description}
              </option>
            ))}
          </select>
          {spec?.has_secret && (
            <p className="mt-1 text-xs text-[color:var(--text-3)]">
              This channel stores credentials ({spec.secret_fields?.join(', ')}).
              {existing && ' Submit the masked value to keep the stored secret.'}
            </p>
          )}
        </div>

        {/* Registry-driven typed config form. Secret fields render as
            password inputs; "***" on edit means "keep stored value". */}
        {spec?.fields?.map((field) => (
          <ChannelConfigField
            key={field.name}
            field={field}
            value={config[field.name]}
            onChange={(v) => setConfig((prev) => ({ ...prev, [field.name]: v }))}
            inputClass={inputClass}
          />
        ))}

        <fieldset className="flex items-center gap-2">
          <label className="flex items-center gap-2 text-xs text-[color:var(--text-1)]">
            <input
              type="checkbox"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
              className="rounded border-[color:var(--border)] accent-[color:var(--signal)]"
            />
            <span className="tabular-nums">enabled</span>
          </label>
        </fieldset>

        {err && (
          <p role="alert" className="text-xs text-[color:var(--danger)]">
            {err}
          </p>
        )}

        {testResult && (
          <p
            role="status"
            className={cn(
              'text-xs',
              testResult.ok
                ? 'text-[color:var(--success)]'
                : 'text-[color:var(--danger)]',
            )}
          >
            {testResult.message}
          </p>
        )}

        <div className="flex items-center gap-2 pt-2">
          {canTest && (
          <Button
            type="button"
            variant="ghost"
            disabled={testMutation.isPending}
            onClick={() => {
              setTestResult(null);
              testMutation.mutate();
            }}
          >
            {testMutation.isPending ? 'Sending…' : 'Send test'}
          </Button>
          )}
          <span className="ml-auto flex gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={mutation.isPending}>
              {mutation.isPending ? 'Saving…' : existing ? 'Save changes' : 'Create channel'}
            </Button>
          </span>
        </div>
      </form>
    </ModalShell>
  );
}

function applyDefaults(
  spec: AlertChannelTypeSpec | undefined,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const field of spec?.fields ?? []) {
    if (field.default !== undefined) out[field.name] = field.default;
  }
  return out;
}

function ChannelConfigField({
  field,
  value,
  onChange,
  inputClass,
}: {
  field: AlertFieldSpec;
  value: unknown;
  onChange: (v: unknown) => void;
  inputClass: string;
}) {
  const id = `channel-cfg-${field.name.replace(/\./g, '-')}`;
  const labelEl = (
    <label htmlFor={id} className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
      {field.label}
      {field.required && <span className="text-[color:var(--danger)]" aria-hidden="true"> *</span>}
    </label>
  );
  const helpEl = field.help && (
    <p className="mt-1 text-xs text-[color:var(--text-3)]">{field.help}</p>
  );

  switch (field.type) {
    case 'boolean':
      return (
        <div>
          <label className="flex items-center gap-2 text-xs text-[color:var(--text-1)]">
            <input
              id={id}
              type="checkbox"
              aria-label={field.label}
              checked={Boolean(value)}
              onChange={(e) => onChange(e.target.checked)}
              className="rounded border-[color:var(--border)] accent-[color:var(--signal)]"
            />
            <span className="tabular-nums">{field.label}</span>
          </label>
          {helpEl}
        </div>
      );
    case 'integer':
      return (
        <div>
          {labelEl}
          <input
            id={id}
            type="number"
            aria-label={field.label}
            value={value === undefined || value === null ? '' : String(value)}
            onChange={(e) => {
              const raw = e.target.value;
              onChange(raw === '' ? undefined : Number(raw));
            }}
            placeholder={field.placeholder}
            className={inputClass}
          />
          {helpEl}
        </div>
      );
    case 'secret':
      return (
        <div>
          {labelEl}
          <input
            id={id}
            type="password"
            aria-label={field.label}
            value={String(value ?? '')}
            onChange={(e) => onChange(e.target.value)}
            placeholder={field.placeholder}
            className={inputClass}
          />
          {helpEl}
        </div>
      );
    default:
      return (
        <div>
          {labelEl}
          <input
            id={id}
            type="text"
            aria-label={field.label}
            value={String(value ?? '')}
            onChange={(e) => onChange(e.target.value)}
            placeholder={field.placeholder}
            className={inputClass}
          />
          {helpEl}
        </div>
      );
  }
}

// ---------------------------------------------------------------------------
// Icons — same 24×24 / stroke=1.5 convention as the rest of the app
// ---------------------------------------------------------------------------

function RuleIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
      <path d="M4 6h16M4 12h10M4 18h13" />
      <circle cx="19" cy="17" r="2" />
    </svg>
  );
}

function BellIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
      <path d="M18 8a6 6 0 00-12 0c0 7-3 9-3 9h18s-3-2-3-9" />
      <path d="M13.7 21a2 2 0 01-3.4 0" />
    </svg>
  );
}
