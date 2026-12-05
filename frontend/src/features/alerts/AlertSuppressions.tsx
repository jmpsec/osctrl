import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation } from '@tanstack/react-query';
import { BellOff, CircleCheck } from 'lucide-react';
import {
  createAlertSilence,
  createAlertAcknowledgement,
  type AlertRule,
  type AlertSilence,
  type AlertAcknowledgement,
} from '$/api/alerts';
import { AuthError } from '$/api/client';
import { ModalShell } from '$/components/feedback/ModalShell';
import { Button } from '$/components/atoms/Button';
import { EmptyState } from '$/components/data/EmptyState';
import { SkeletonRow } from '$/components/data/Skeleton';
import { StatusBadge } from '$/components/data/StatusBadge';
import { formatAbsolute, formatRelative } from '$/lib/time';
import { cn } from '$/lib/cn';

/**
 * Alert suppressions: silences (also maintenance windows) and
 * acknowledgements.
 *
 * Both are time-bounded rows that mute matching hits before they reach a
 * channel or consume a cooldown window. They take effect immediately on
 * every osctrl-tls replica — the dispatch worker reads them from the shared
 * database — so, unlike rules and channels, they need no "Apply changes".
 * Revoking soft-deletes the row: it disappears from these lists but stays
 * in the audit trail.
 */

const GLOBAL_ENV_ID = 0;
/** rule_id sentinel that widens a silence to every rule. */
const ALL_RULES_ID = 0;

// ───────────────────────────── durations ─────────────────────────────

/** Expiry presets shared by both editors, in milliseconds. */
const DURATIONS = {
  '1h': 3_600_000,
  '4h': 14_400_000,
  '24h': 86_400_000,
  '7d': 604_800_000,
} as const;

type DurationKey = keyof typeof DURATIONS;

/** Sentinel for the select: show a datetime picker instead of a preset. */
const CUSTOM = 'custom';

type ExpiryChoice = DurationKey | typeof CUSTOM;

/** Presets in order, with the locale key of their label. */
const DURATION_OPTIONS: { value: DurationKey; labelKey: string }[] = [
  { value: '1h', labelKey: 'commonExt.hour' },
  { value: '4h', labelKey: 'commonExt.hours4' },
  { value: '24h', labelKey: 'commonExt.hours24' },
  { value: '7d', labelKey: 'commonExt.days7' },
];

/** Resolves an expiry choice against "now": a preset offset, or the
 * datetime-local value. Returns an invalid Date when the input is unparsable. */
function resolveExpiry(choice: ExpiryChoice, raw: string, now: Date): Date {
  if (choice === CUSTOM) return new Date(raw);
  return new Date(now.getTime() + DURATIONS[choice]);
}

/** Formats a Date as the value of an <input type="datetime-local">: local
 * wall-clock time at minute precision, with no zone suffix. */
function toLocalInputValue(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

// ───────────────────────────── status ─────────────────────────────

type SuppressionStatus = 'active' | 'scheduled' | 'expired';

/**
 * Derives a silence's status from its timestamps rather than from the
 * server's `active` flag, so the status badge and the sort order (active,
 * then scheduled, then expired) always agree with each other.
 */
function silenceStatus(s: Pick<AlertSilence, 'starts_at' | 'ends_at'>, now: number): SuppressionStatus {
  const start = new Date(s.starts_at).getTime();
  const end = new Date(s.ends_at).getTime();
  if (end <= now) return 'expired';
  if (start > now) return 'scheduled';
  return 'active';
}

function acknowledgementStatus(a: Pick<AlertAcknowledgement, 'expires_at'>, now: number): SuppressionStatus {
  return new Date(a.expires_at).getTime() > now ? 'active' : 'expired';
}

const STATUS_RANK: Record<SuppressionStatus, number> = { active: 0, scheduled: 1, expired: 2 };

const STATUS_VARIANT: Record<SuppressionStatus, 'success' | 'info' | 'dim'> = {
  active: 'success',
  scheduled: 'info',
  expired: 'dim',
};

// ───────────────────────────── tab ─────────────────────────────

const SUPPRESSIONS_GRID =
  'grid grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_minmax(0,1.6fr)_minmax(0,1.3fr)_150px] items-center gap-3 px-4';

/** Shared between the header and each row so the two never drift. */
function SuppressionTableHeader({ columns }: { columns: React.ReactNode[] }) {
  return (
    <div
      className={cn(
        SUPPRESSIONS_GRID,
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

/** Scope column: the rule (or every rule) on the first line, then the
 * environment and any tag, node or entity narrowing below it. */
function SuppressionScope({
  ruleID,
  environmentID,
  tag,
  nodeUUID,
  entity,
  ruleName,
  envName,
}: {
  ruleID: number;
  environmentID: number;
  /** The tag's name, or `#id` for a tag deleted since; undefined = no tag scope. */
  tag?: string;
  nodeUUID?: string;
  entity?: string;
  ruleName: (id: number) => string;
  envName: (id: number) => string;
}) {
  const { t } = useTranslation();
  return (
    <div className="min-w-0">
      <div className="font-medium text-[color:var(--text-1)] truncate">
        {ruleID === ALL_RULES_ID ? t('alertsPage.allRules') : ruleName(ruleID)}
      </div>
      <div className="text-xs text-[color:var(--text-3)] truncate">
        {[envName(environmentID), tag, nodeUUID, entity].filter(Boolean).join(' · ')}
      </div>
    </div>
  );
}

/** Renders a silence's tag scope: the name when the server resolved it,
 * the ID of a tag deleted since, nothing for an untagged silence. */
function silenceTag(s: Pick<AlertSilence, 'tag_id' | 'tag_name'>): string | undefined {
  if (!s.tag_id) return undefined;
  return s.tag_name || `#${s.tag_id}`;
}

/** Destructive row action (revoke / clear): muted until hovered, then red. */
function RowAction({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="text-xs px-1.5 py-0.5 rounded text-[color:var(--text-3)] hover:text-[color:var(--danger)] hover:bg-[color:var(--bg-3)]"
    >
      {label}
    </button>
  );
}

/** Two timestamp lines: the relative time of the boundary that matters
 * (when a scheduled window starts, otherwise when it ends) over the
 * absolute end time. The full window is in the tooltip. */
function SuppressionTime({
  startsAt,
  endsAt,
  status,
}: {
  startsAt: string;
  endsAt: string;
  status: SuppressionStatus;
}) {
  const boundary = status === 'scheduled' ? startsAt : endsAt;
  return (
    <div
      className="min-w-0 text-xs tabular-nums"
      title={`${formatAbsolute(startsAt)} → ${formatAbsolute(endsAt)}`}
    >
      <div className="text-[color:var(--text-2)]">{formatRelative(boundary)}</div>
      <div className="text-[color:var(--text-3)] truncate">
        {status === 'scheduled' ? `${formatAbsolute(startsAt)} → ` : ''}{formatAbsolute(endsAt)}
      </div>
    </div>
  );
}

/**
 * The Suppressions tab: silences and maintenance windows on top,
 * acknowledgements below. Rows are listed live first (active, then
 * scheduled) and expired ones after, so retained audit rows never push the
 * ones still muting alerts out of view.
 */
export function SuppressionsTab({
  silences,
  acknowledgements,
  loading,
  envName,
  ruleName,
  canWrite,
  onNewSilence,
  onNewAcknowledgement,
  onRevokeSilence,
  onClearAcknowledgement,
}: {
  silences: AlertSilence[];
  acknowledgements: AlertAcknowledgement[];
  loading: boolean;
  envName: (id: number) => string;
  ruleName: (id: number) => string;
  /** Presentation only; the API enforces the alert-admin role. */
  canWrite: boolean;
  onNewSilence: () => void;
  onNewAcknowledgement: () => void;
  onRevokeSilence: (id: number) => void;
  onClearAcknowledgement: (id: number) => void;
}) {
  const { t } = useTranslation();
  const now = Date.now();
  const sortedSilences = [...silences].sort(
    (a, b) =>
      STATUS_RANK[silenceStatus(a, now)] - STATUS_RANK[silenceStatus(b, now)] ||
      new Date(a.ends_at).getTime() - new Date(b.ends_at).getTime(),
  );
  const sortedAcknowledgements = [...acknowledgements].sort(
    (a, b) =>
      STATUS_RANK[acknowledgementStatus(a, now)] - STATUS_RANK[acknowledgementStatus(b, now)] ||
      new Date(a.expires_at).getTime() - new Date(b.expires_at).getTime(),
  );

  const statusBadge = (status: SuppressionStatus) => (
    <StatusBadge
      variant={STATUS_VARIANT[status]}
      label={
        status === 'active'
          ? t('commonExt.active')
          : status === 'scheduled'
            ? t('alertsPage.scheduled')
            : t('commonExt.expired')
      }
    />
  );

  return (
    <div>
      <section aria-labelledby="alert-silences-heading" className="border-b border-[color:var(--border)]">
        <div className="flex items-center gap-3 px-4 py-3 flex-wrap">
          <h2
            id="alert-silences-heading"
            className="text-sm font-semibold text-[color:var(--text-1)]"
          >
            {t('alertsPage.silencesTitle')}
          </h2>
          <p className="text-xs text-[color:var(--text-3)]">
            Mute matching alerts from now or during a planned window. Takes effect at once on
            every osctrl-tls replica; no reload needed.
          </p>
          {canWrite && (
            <div className="ml-auto">
              <Button type="button" size="sm" onClick={onNewSilence}>
                {t('alertsPage.newSilence')}
              </Button>
            </div>
          )}
        </div>
        {loading ? (
          <div className="divide-y divide-[color:var(--border)]">
            {Array.from({ length: 3 }).map((_, i) => (
              <SkeletonRow key={i} cells={5} />
            ))}
          </div>
        ) : sortedSilences.length === 0 ? (
          <EmptyState
            icon={<BellOff size={20} />}
            title={t('alertsPage.noSilences')}
            description="Create a silence to stop notifications for a rule, a node, or a whole environment while it is being fixed."
          />
        ) : (
          <div className="divide-y divide-[color:var(--border)]">
            <SuppressionTableHeader
              columns={[
                t('alertsPage.colScope'),
                t('alertsPage.colOwner'),
                t('alertsPage.colReason'),
                t('alertsPage.colWindow'),
                t('commonExt.status'),
              ]}
            />
            {sortedSilences.map((s) => {
              const status = silenceStatus(s, now);
              return (
                <div
                  key={s.id}
                  className={cn(SUPPRESSIONS_GRID, 'py-2.5 text-sm hover:bg-[color:var(--bg-2)] transition-colors')}
                >
                  <SuppressionScope
                    ruleID={s.rule_id}
                    environmentID={s.environment_id}
                    tag={silenceTag(s)}
                    nodeUUID={s.node_uuid}
                    entity={s.entity}
                    ruleName={ruleName}
                    envName={envName}
                  />
                  <div className="text-xs text-[color:var(--text-2)] truncate" title={s.owner}>
                    {s.owner}
                  </div>
                  <div className="text-xs text-[color:var(--text-2)] truncate" title={s.reason}>
                    {s.reason}
                  </div>
                  <SuppressionTime startsAt={s.starts_at} endsAt={s.ends_at} status={status} />
                  <div className="flex items-center justify-end gap-2">
                    {statusBadge(status)}
                    {canWrite && status !== 'expired' && (
                      <RowAction label={t('alertsPage.revoke')} onClick={() => onRevokeSilence(s.id)} />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      <section aria-labelledby="alert-acknowledgements-heading">
        <div className="flex items-center gap-3 px-4 py-3 flex-wrap">
          <h2
            id="alert-acknowledgements-heading"
            className="text-sm font-semibold text-[color:var(--text-1)]"
          >
            {t('alertsPage.acknowledgementsTitle')}
          </h2>
          <p className="text-xs text-[color:var(--text-3)]">
            An operator takes ownership of one alert and mutes repeats until it expires. Takes
            precedence over a silence, so the owner is always on record.
          </p>
          {canWrite && (
            <div className="ml-auto">
              <Button type="button" size="sm" onClick={onNewAcknowledgement}>
                {t('alertsPage.newAcknowledgement')}
              </Button>
            </div>
          )}
        </div>
        {loading ? (
          <div className="divide-y divide-[color:var(--border)]">
            {Array.from({ length: 2 }).map((_, i) => (
              <SkeletonRow key={i} cells={5} />
            ))}
          </div>
        ) : sortedAcknowledgements.length === 0 ? (
          <EmptyState
            icon={<CircleCheck size={20} />}
            title={t('alertsPage.noAcknowledgements')}
            description="Acknowledge an alert from the History tab, or here, to record who is handling it."
          />
        ) : (
          <div className="divide-y divide-[color:var(--border)]">
            <SuppressionTableHeader
              columns={[
                t('alertsPage.colScope'),
                t('alertsPage.colOwner'),
                t('alertsPage.colReason'),
                t('commonExt.expiration'),
                t('commonExt.status'),
              ]}
            />
            {sortedAcknowledgements.map((a) => {
              const status = acknowledgementStatus(a, now);
              return (
                <div
                  key={a.id}
                  className={cn(SUPPRESSIONS_GRID, 'py-2.5 text-sm hover:bg-[color:var(--bg-2)] transition-colors')}
                >
                  <SuppressionScope
                    ruleID={a.rule_id}
                    environmentID={a.environment_id}
                    nodeUUID={a.node_uuid}
                    entity={a.entity}
                    ruleName={ruleName}
                    envName={envName}
                  />
                  <div className="text-xs text-[color:var(--text-2)] truncate" title={a.owner}>
                    {a.owner}
                  </div>
                  <div className="text-xs text-[color:var(--text-2)] truncate" title={a.note}>
                    {a.note || '—'}
                  </div>
                  <div className="min-w-0 text-xs tabular-nums" title={formatAbsolute(a.expires_at)}>
                    <div className="text-[color:var(--text-2)]">{formatRelative(a.expires_at)}</div>
                    <div className="text-[color:var(--text-3)] truncate">{formatAbsolute(a.expires_at)}</div>
                  </div>
                  <div className="flex items-center justify-end gap-2">
                    {statusBadge(status)}
                    {canWrite && status === 'active' && (
                      <RowAction
                        label={t('commonExt.clear')}
                        onClick={() => onClearAcknowledgement(a.id)}

                      />
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}

// ───────────────────────────── shared form pieces ─────────────────────────────

const inputClass = cn(
  'w-full px-3 py-2 text-sm rounded-md border border-[color:var(--border)]',
  'bg-[color:var(--bg-3)] text-[color:var(--text-1)] tabular-nums',
  'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
);

function FormError({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <p role="alert" className="text-xs text-[color:var(--danger)]">
      {message}
    </p>
  );
}

/** Environment <select> with the global (every environment) option first. */
function EnvironmentSelect({
  id,
  value,
  envs,
  onChange,
}: {
  id: string;
  value: number;
  envs: { id: number; name: string }[];
  onChange: (id: number) => void;
}) {
  const { t } = useTranslation();
  return (
    <div>
      <label htmlFor={id} className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
        {t('commonExt.environment')}
      </label>
      <select id={id} value={value} onChange={(e) => onChange(Number(e.target.value))} className={inputClass}>
        <option value={GLOBAL_ENV_ID}>Global (all environments)</option>
        {envs.map((e) => (
          <option key={e.id} value={e.id}>
            {e.name}
          </option>
        ))}
      </select>
    </div>
  );
}

/**
 * Expiry picker: a preset duration from now, or an explicit datetime
 * (the "other" choice). `raw`/`onRaw` carry the datetime-local value,
 * which is only read when the choice is CUSTOM.
 */
function ExpiryPicker({
  id,
  label,
  choice,
  raw,
  onChoice,
  onRaw,
}: {
  id: string;
  label: string;
  choice: ExpiryChoice;
  raw: string;
  onChoice: (c: ExpiryChoice) => void;
  onRaw: (v: string) => void;
}) {
  const { t } = useTranslation();
  return (
    <div>
      <label htmlFor={id} className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
        {label}
      </label>
      <select
        id={id}
        value={choice}
        onChange={(e) => onChoice(e.target.value as ExpiryChoice)}
        className={inputClass}
      >
        {DURATION_OPTIONS.map((o) => (
          <option key={o.value} value={o.value}>
            {t(o.labelKey)}
          </option>
        ))}
        <option value={CUSTOM}>{t('commonExt.other')}…</option>
      </select>
      {choice === CUSTOM && (
        <input
          type="datetime-local"
          aria-label={`${label} (${t('commonExt.other')})`}
          value={raw}
          onChange={(e) => onRaw(e.target.value)}
          className={cn(inputClass, 'mt-2')}
        />
      )}
    </div>
  );
}

/** Node / entity narrowing shared by both editors. Both are optional;
 * empty means every node / every entity in scope. */
function ScopeFields({
  idPrefix,
  nodeUUID,
  entity,
  onNode,
  onEntity,
}: {
  idPrefix: string;
  nodeUUID: string;
  entity: string;
  onNode: (v: string) => void;
  onEntity: (v: string) => void;
}) {
  return (
    <div className="grid grid-cols-2 gap-3">
      <div>
        <label htmlFor={`${idPrefix}-node`} className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
          Node UUID <span className="font-normal text-[color:var(--text-3)]">(empty = every node)</span>
        </label>
        <input
          id={`${idPrefix}-node`}
          type="text"
          value={nodeUUID}
          onChange={(e) => onNode(e.target.value)}
          placeholder="e.g. 5A3F8B2C-…"
          className={cn(inputClass, 'font-mono')}
        />
      </div>
      <div>
        <label htmlFor={`${idPrefix}-entity`} className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
          Entity <span className="font-normal text-[color:var(--text-3)]">(empty = every match)</span>
        </label>
        <input
          id={`${idPrefix}-entity`}
          type="text"
          value={entity}
          onChange={(e) => onEntity(e.target.value)}
          placeholder="e.g. web-1:file_events"
          className={cn(inputClass, 'font-mono')}
        />
      </div>
    </div>
  );
}

/** Rule <select>. Rule names are only unique per environment, so each option
 * carries its environment. A rule missing from the list (deleted since the
 * row was created, or filtered out) still shows as its ID. */
function RuleSelect({
  id,
  value,
  rules,
  envName,
  allowAll,
  onChange,
}: {
  id: string;
  value: number;
  rules: AlertRule[];
  envName: (id: number) => string;
  /** Adds the "every rule" option (silences only; an acknowledgement needs one rule). */
  allowAll: boolean;
  onChange: (id: number) => void;
}) {
  const { t } = useTranslation();
  const known = rules.some((r) => r.id === value);
  return (
    <div>
      <label htmlFor={id} className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
        {t('alertsPage.colRule')}
      </label>
      <select id={id} value={value} onChange={(e) => onChange(Number(e.target.value))} className={inputClass}>
        {allowAll ? (
          <option value={ALL_RULES_ID}>{t('alertsPage.allRules')}</option>
        ) : (
          // Without a placeholder the browser would show the first rule as
          // selected while the form still holds "no rule" and refuses to submit.
          <option value={ALL_RULES_ID}>Select a rule…</option>
        )}
        {!known && value !== ALL_RULES_ID && <option value={value}>#{value}</option>}
        {rules.map((r) => (
          <option key={r.id} value={r.id}>
            {rules.some((o) => o.id !== r.id && o.name === r.name) ? `${r.name} — ${envName(r.environment_id)}` : r.name}
          </option>
        ))}
      </select>
      {!allowAll && rules.length === 0 && (
        <p className="mt-1 text-xs text-[color:var(--text-3)]">
          No alert rules yet. Create one in the Rules tab first.
        </p>
      )}
    </div>
  );
}

function ModalFooter({
  pending,
  onClose,
  submitLabel,
}: {
  pending: boolean;
  onClose: () => void;
  submitLabel: string;
}) {
  return (
    <div className="flex justify-end gap-2 pt-2">
      <Button type="button" variant="ghost" onClick={onClose}>
        Cancel
      </Button>
      <Button type="submit" disabled={pending}>
        {pending ? 'Saving…' : submitLabel}
      </Button>
    </div>
  );
}

// ───────────────────────────── silence editor ─────────────────────────────

/**
 * Creates a silence / maintenance window. Starts now unless the operator
 * schedules a start; ends after a preset or at an explicit time. The owner
 * is recorded server-side as the signed-in user.
 */
export function SilenceEditorModal({
  rules,
  envs,
  envName,
  tags,
  tagsUnavailable,
  onClose,
  onSaved,
}: {
  rules: AlertRule[];
  envs: { id: number; name: string }[];
  envName: (id: number) => string;
  /** Every tag the account can list, for the optional tag scope. */
  tags: { id: number; name: string; environment_id: number }[];
  /** Set when the tags list could not be read: the picker then offers no
   * tags and says why, rather than looking like an empty fleet. */
  tagsUnavailable: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useTranslation();
  const [envID, setEnvID] = useState(GLOBAL_ENV_ID);
  const [ruleID, setRuleID] = useState(ALL_RULES_ID);
  const [tagID, setTagID] = useState(0);
  const [nodeUUID, setNodeUUID] = useState('');
  const [entity, setEntity] = useState('');
  const [reason, setReason] = useState('');
  const [scheduled, setScheduled] = useState(false);
  const [startsAt, setStartsAt] = useState(() => toLocalInputValue(new Date(Date.now() + DURATIONS['1h'])));
  const [endsChoice, setEndsChoice] = useState<ExpiryChoice>('1h');
  const [endsAt, setEndsAt] = useState(() => toLocalInputValue(new Date(Date.now() + DURATIONS['1h'])));
  const [err, setErr] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: createAlertSilence,
    onSuccess: onSaved,
    onError: (e) => {
      if (e instanceof AuthError) return;
      setErr(e instanceof Error ? e.message : 'Save failed');
    },
  });

  const submit = () => {
    if (!reason.trim()) {
      setErr('Reason is required');
      return;
    }
    const now = new Date();
    let start: Date | undefined;
    if (scheduled) {
      start = new Date(startsAt);
      if (Number.isNaN(start.getTime())) {
        setErr('Start time is not a valid date');
        return;
      }
    }
    const end = resolveExpiry(endsChoice, endsAt, now);
    if (Number.isNaN(end.getTime())) {
      setErr('End time is not a valid date');
      return;
    }
    if (start && end <= start) {
      setErr('End time must be after the start time');
      return;
    }
    if (end <= now) {
      setErr('End time must be in the future');
      return;
    }
    mutation.mutate({
      environment_id: envID,
      rule_id: ruleID,
      tag_id: tagID || undefined,
      node_uuid: nodeUUID.trim() || undefined,
      entity: entity.trim() || undefined,
      reason: reason.trim(),
      starts_at: start?.toISOString(),
      ends_at: end.toISOString(),
    });
  };

  return (
    <ModalShell
      title="New silence"
      titleId="alert-silence-editor-title"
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
        <div className="grid grid-cols-2 gap-3">
          <EnvironmentSelect id="silence-env" value={envID} envs={envs} onChange={setEnvID} />
          <RuleSelect
            id="silence-rule"
            value={ruleID}
            rules={rules}
            envName={envName}
            allowAll
            onChange={setRuleID}
          />
        </div>

        <div>
          <label htmlFor="silence-tag" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            Tag <span className="font-normal text-[color:var(--text-3)]">(empty = every node; only nodes carrying the tag)</span>
          </label>
          <select
            id="silence-tag"
            value={tagID}
            onChange={(e) => setTagID(Number(e.target.value))}
            className={inputClass}
          >
            <option value={0}>Every node</option>
            {tags.map((tg) => (
              <option key={tg.id} value={tg.id}>
                {tags.some((o) => o.id !== tg.id && o.name === tg.name)
                  ? `${tg.name} — ${envName(tg.environment_id)}`
                  : tg.name}
              </option>
            ))}
          </select>
          {tagsUnavailable && (
            <p className="mt-1 text-xs text-[color:var(--text-3)]">
              The tags list is not readable by your account, so no tag can be picked here. Scope by
              tag with osctrl-cli or the API instead.
            </p>
          )}
        </div>

        <ScopeFields
          idPrefix="silence"
          nodeUUID={nodeUUID}
          entity={entity}
          onNode={setNodeUUID}
          onEntity={setEntity}
        />

        <div>
          <label htmlFor="silence-reason" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            {t('alertsPage.colReason')}
          </label>
          <textarea
            id="silence-reason"
            rows={3}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="e.g. Disk encryption rollout — clients reboot repeatedly between 02:00 and 06:00"
            className={cn(inputClass, 'resize-y')}
          />
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor="silence-start" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
              Starts
            </label>
            <select
              id="silence-start"
              value={scheduled ? 'scheduled' : 'now'}
              onChange={(e) => setScheduled(e.target.value === 'scheduled')}
              className={inputClass}
            >
              <option value="now">Now</option>
              <option value="scheduled">{t('alertsPage.scheduled')}…</option>
            </select>
            {scheduled && (
              <input
                type="datetime-local"
                aria-label="Starts at"
                value={startsAt}
                onChange={(e) => setStartsAt(e.target.value)}
                className={cn(inputClass, 'mt-2')}
              />
            )}
          </div>
          <ExpiryPicker
            id="silence-ends"
            label="Ends"
            choice={endsChoice}
            raw={endsAt}
            onChoice={setEndsChoice}
            onRaw={setEndsAt}
          />
        </div>

        <p className="text-xs text-[color:var(--text-3)]">
          Matching alerts are muted on every osctrl-tls replica at once and listed in History as
          silenced, with your username as owner. Revoking keeps the row for audit.
        </p>

        <FormError message={err} />
        <ModalFooter pending={mutation.isPending} onClose={onClose} submitLabel="Create silence" />
      </form>
    </ModalShell>
  );
}

// ───────────────────────────── acknowledgement editor ─────────────────────────────

/** Values carried from a History row into a new acknowledgement. */
export interface AcknowledgementPreset {
  rule_id: number;
  environment_id: number;
  node_uuid?: string;
  entity?: string;
}

/**
 * Acknowledges one rule (optionally narrowed to a node and entity). Opened
 * blank from the Suppressions tab or prefilled from a History row; either
 * way the owner is the signed-in user.
 */
export function AcknowledgementEditorModal({
  rules,
  envs,
  envName,
  preset,
  onClose,
  onSaved,
}: {
  rules: AlertRule[];
  envs: { id: number; name: string }[];
  envName: (id: number) => string;
  preset?: AcknowledgementPreset;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { t } = useTranslation();
  const ruleEnv = (id: number) => rules.find((r) => r.id === id)?.environment_id ?? GLOBAL_ENV_ID;
  const [ruleID, setRuleID] = useState(preset?.rule_id ?? ALL_RULES_ID);
  // The default environment follows the rule (a global rule → every
  // environment) unless the operator picks another one.
  const [envID, setEnvID] = useState(preset?.environment_id ?? ruleEnv(preset?.rule_id ?? ALL_RULES_ID));
  const [nodeUUID, setNodeUUID] = useState(preset?.node_uuid ?? '');
  const [entity, setEntity] = useState(preset?.entity ?? '');
  const [note, setNote] = useState('');
  const [expiresChoice, setExpiresChoice] = useState<ExpiryChoice>('24h');
  const [expiresAt, setExpiresAt] = useState(() => toLocalInputValue(new Date(Date.now() + DURATIONS['24h'])));
  const [err, setErr] = useState<string | null>(null);

  const mutation = useMutation({
    mutationFn: createAlertAcknowledgement,
    onSuccess: onSaved,
    onError: (e) => {
      if (e instanceof AuthError) return;
      setErr(e instanceof Error ? e.message : 'Save failed');
    },
  });

  const submit = () => {
    if (ruleID === ALL_RULES_ID) {
      setErr('Select the rule to acknowledge');
      return;
    }
    const now = new Date();
    const expires = resolveExpiry(expiresChoice, expiresAt, now);
    if (Number.isNaN(expires.getTime())) {
      setErr('Expiry is not a valid date');
      return;
    }
    if (expires <= now) {
      setErr('Expiry must be in the future');
      return;
    }
    mutation.mutate({
      environment_id: envID,
      rule_id: ruleID,
      node_uuid: nodeUUID.trim() || undefined,
      entity: entity.trim() || undefined,
      note: note.trim() || undefined,
      expires_at: expires.toISOString(),
    });
  };

  return (
    <ModalShell
      title="Acknowledge alert"
      titleId="alert-acknowledgement-editor-title"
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
        <div className="grid grid-cols-2 gap-3">
          <RuleSelect
            id="ack-rule"
            value={ruleID}
            rules={rules}
            envName={envName}
            allowAll={false}
            onChange={(id) => {
              setRuleID(id);
              setEnvID(ruleEnv(id));
            }}
          />
          <EnvironmentSelect id="ack-env" value={envID} envs={envs} onChange={setEnvID} />
        </div>

        <ScopeFields
          idPrefix="ack"
          nodeUUID={nodeUUID}
          entity={entity}
          onNode={setNodeUUID}
          onEntity={setEntity}
        />

        <div>
          <label htmlFor="ack-note" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            Note <span className="font-normal text-[color:var(--text-3)]">(shown to other operators)</span>
          </label>
          <textarea
            id="ack-note"
            rows={3}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            placeholder="e.g. Investigating with endpoint team; ticket INC-4711"
            className={cn(inputClass, 'resize-y')}
          />
        </div>

        <ExpiryPicker
          id="ack-expires"
          label={t('commonExt.expiration')}
          choice={expiresChoice}
          raw={expiresAt}
          onChoice={setExpiresChoice}
          onRaw={setExpiresAt}
        />

        <p className="text-xs text-[color:var(--text-3)]">
          Repeat alerts for this rule are muted until the expiry and listed in History as
          acknowledged, with your username as owner. Clearing keeps the row for audit.
        </p>

        <FormError message={err} />
        <ModalFooter pending={mutation.isPending} onClose={onClose} submitLabel="Acknowledge" />
      </form>
    </ModalShell>
  );
}
