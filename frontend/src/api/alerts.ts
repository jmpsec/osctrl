/**
 * Alerts API client.
 *
 * Access to the alerting subsystem: rules (what to watch), channels
 * (where notifications go), recent history (what was sent), silences and
 * acknowledgements (what is muted, by whom, until when), and the apply
 * command that hot-reloads osctrl-tls. Channel configs redact secret
 * fields unless reveal=1; an update submitting the "***" placeholder
 * preserves the stored secret server-side.
 */
import { apiFetch } from './client';
import type { ServiceCommand } from './service-config';

/** Wire shape matching handlers.alertRuleDTO. */
export interface AlertRule {
  id: number;
  created_at: string;
  updated_at: string;
  name: string;
  environment_id: number;
  source: string;
  /** Scopes the rule to one node (set by the node detail "alert on this
   * node" flow). Empty = all nodes. */
  node_uuid: string;
  match_type: string;
  match_field: string;
  match_value: string;
  status_severity: string;
  vuln_min_severity?: string;
  cooldown_minutes: number;
  /** What the cooldown/digest key keeps apart: detail | entity | node | rule. */
  group_by: string;
  /** Buffer minutes before one summarized digest; 0 notifies immediately. */
  digest_minutes: number;
  channel_ids: number[];
  enabled: boolean;
  info: string;
}

/** Wire shape matching handlers.alertChannelDTO. */
export interface AlertChannel {
  id: number;
  created_at: string;
  updated_at: string;
  name: string;
  environment_id: number;
  type: string;
  enabled: boolean;
  config: unknown;
  info: string;
}

/** Wire shape matching alerts.AlertHistory. */
export interface AlertHistoryEntry {
  id: number;
  created_at: string;
  rule_id: number;
  rule_name: string;
  channel_id: number;
  channel_name: string;
  environment: string;
  node_uuid: string;
  entity: string;
  detail: string;
  /** dispatched | acknowledged | silenced. Muted rows carry no channel. */
  outcome?: string;
  /** Owner of the acknowledgement or silence that muted the hit. */
  suppressed_by?: string;
  /** How many hits a digest notification summarized; 0 for an ordinary row. */
  digest_count?: number;
  /** The rule's digest window at dispatch time, in minutes. */
  digest_minutes?: number;
}

/** Outcomes a history row can carry; mirrors alerts.HistoryOutcome*. */
export const ALERT_OUTCOME_DISPATCHED = 'dispatched';
export const ALERT_OUTCOME_ACKNOWLEDGED = 'acknowledged';
export const ALERT_OUTCOME_SILENCED = 'silenced';

/** Wire shape matching handlers.alertSilenceDTO. */
export interface AlertSilence {
  id: number;
  created_at: string;
  /** 0 = every environment. */
  environment_id: number;
  /** 0 = every rule. */
  rule_id: number;
  /** Narrows the silence to nodes carrying this tag. 0 = every node.
   * tag_name is resolved by the server and absent for a deleted tag. */
  tag_id: number;
  tag_name?: string;
  /** Empty = every node. */
  node_uuid?: string;
  /** Empty = every entity. */
  entity?: string;
  owner: string;
  reason: string;
  starts_at: string;
  ends_at: string;
  /** Server-computed: starts_at <= now < ends_at. */
  active: boolean;
}

/** Wire shape matching handlers.alertAcknowledgementDTO. */
export interface AlertAcknowledgement {
  id: number;
  created_at: string;
  environment_id: number;
  rule_id: number;
  node_uuid?: string;
  entity?: string;
  owner: string;
  note?: string;
  expires_at: string;
  /** Server-computed: now < expires_at. */
  active: boolean;
}

/** One field in a channel type's config schema. Drives the dynamic form. */
export interface AlertFieldSpec {
  name: string;
  label: string;
  /** string | integer | boolean | secret */
  type: string;
  required: boolean;
  placeholder?: string;
  help?: string;
  default?: unknown;
}

/** One entry in the GET /api/v1/alerts/channels/types registry response. */
export interface AlertChannelTypeSpec {
  type: string;
  description: string;
  has_secret: boolean;
  secret_fields?: string[];
  fields?: AlertFieldSpec[];
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

export interface AlertRuleRequest {
  name: string;
  environment_id: number;
  source: string;
  node_uuid?: string;
  match_type: string;
  match_field?: string;
  match_value: string;
  status_severity?: string;
  vuln_min_severity?: string;
  cooldown_minutes?: number;
  group_by?: string;
  digest_minutes?: number;
  channel_ids?: number[];
  enabled: boolean;
  info?: string;
}

/** GET /api/v1/alerts/rules?env={id}. */
export function listAlertRules(opts?: { env?: number }): Promise<AlertRule[]> {
  const params = new URLSearchParams();
  if (opts?.env !== undefined) params.set('env', String(opts.env));
  const qs = params.toString();
  return apiFetch<AlertRule[]>(`/api/v1/alerts/rules${qs ? `?${qs}` : ''}`);
}

/** POST /api/v1/alerts/rules. */
export function createAlertRule(body: AlertRuleRequest): Promise<AlertRule> {
  return apiFetch<AlertRule>('/api/v1/alerts/rules', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** PUT /api/v1/alerts/rules/{id}. */
export function updateAlertRule(id: number, body: AlertRuleRequest): Promise<AlertRule> {
  return apiFetch<AlertRule>(`/api/v1/alerts/rules/${id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** DELETE /api/v1/alerts/rules/{id}. Returns 204 No Content. */
export function deleteAlertRule(id: number): Promise<void> {
  return apiFetch<void>(`/api/v1/alerts/rules/${id}`, { method: 'DELETE' });
}

// ---------------------------------------------------------------------------
// Channels
// ---------------------------------------------------------------------------

export interface AlertChannelRequest {
  name: string;
  environment_id: number;
  type: string;
  enabled: boolean;
  config: unknown;
  info?: string;
}

/** GET /api/v1/alerts/channels?env={id}&reveal={0|1}. */
export function listAlertChannels(opts?: {
  env?: number;
  reveal?: boolean;
}): Promise<AlertChannel[]> {
  const params = new URLSearchParams();
  if (opts?.env !== undefined) params.set('env', String(opts.env));
  if (opts?.reveal) params.set('reveal', '1');
  const qs = params.toString();
  return apiFetch<AlertChannel[]>(`/api/v1/alerts/channels${qs ? `?${qs}` : ''}`);
}

/** GET /api/v1/alerts/channels/types. */
export function listAlertChannelTypes(): Promise<AlertChannelTypeSpec[]> {
  return apiFetch<AlertChannelTypeSpec[]>('/api/v1/alerts/channels/types');
}

/** POST /api/v1/alerts/channels. */
export function createAlertChannel(body: AlertChannelRequest): Promise<AlertChannel> {
  return apiFetch<AlertChannel>('/api/v1/alerts/channels', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/**
 * POST /api/v1/alerts/channels/test — deliver one test notification
 * through this config without storing it. Pass `id` when testing a saved
 * channel so secrets left as "***" are merged from the stored row.
 */
export function testAlertChannel(body: {
  id?: number;
  type: string;
  config: unknown;
}): Promise<{ message: string }> {
  return apiFetch('/api/v1/alerts/channels/test', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** PUT /api/v1/alerts/channels/{id}. */
export function updateAlertChannel(id: number, body: AlertChannelRequest): Promise<AlertChannel> {
  return apiFetch<AlertChannel>(`/api/v1/alerts/channels/${id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** DELETE /api/v1/alerts/channels/{id}. Returns 204 No Content. */
export function deleteAlertChannel(id: number): Promise<void> {
  return apiFetch<void>(`/api/v1/alerts/channels/${id}`, { method: 'DELETE' });
}

// ---------------------------------------------------------------------------
// History + apply
// ---------------------------------------------------------------------------

/** GET /api/v1/alerts/history?limit={n}. */
export function listAlertHistory(limit?: number): Promise<AlertHistoryEntry[]> {
  const qs = limit !== undefined ? `?limit=${limit}` : '';
  return apiFetch<AlertHistoryEntry[]>(`/api/v1/alerts/history${qs}`);
}

/** POST /api/v1/alerts/apply — queue a hot-reload of osctrl-tls rules and channels. */
export function applyAlerts(): Promise<{
  message: string;
  service?: string;
  command?: ServiceCommand;
}> {
  return apiFetch('/api/v1/alerts/apply', { method: 'POST' });
}

// ---------------------------------------------------------------------------
// Silences (also maintenance windows) + acknowledgements
// ---------------------------------------------------------------------------

/** Body for POST /api/v1/alerts/silences. Omit starts_at to start now;
 * ends_at is required and must be in the future. Owner defaults to the
 * authenticated user server-side. */
export interface AlertSilenceRequest {
  environment_id: number;
  rule_id: number;
  /** ID of a tag the muted nodes must carry; omit for every node. */
  tag_id?: number;
  node_uuid?: string;
  entity?: string;
  reason: string;
  starts_at?: string;
  ends_at: string;
}

/** Body for POST /api/v1/alerts/acknowledgements. rule_id is required and
 * expires_at must be in the future. The owner is always the authenticated user. */
export interface AlertAcknowledgementRequest {
  environment_id: number;
  rule_id: number;
  node_uuid?: string;
  entity?: string;
  note?: string;
  expires_at: string;
}

/** GET /api/v1/alerts/silences?env={id}. */
export function listAlertSilences(opts?: { env?: number }): Promise<AlertSilence[]> {
  const params = new URLSearchParams();
  if (opts?.env !== undefined) params.set('env', String(opts.env));
  const qs = params.toString();
  return apiFetch<AlertSilence[]>(`/api/v1/alerts/silences${qs ? `?${qs}` : ''}`);
}

/** POST /api/v1/alerts/silences. Returns 201 with the created row. */
export function createAlertSilence(body: AlertSilenceRequest): Promise<AlertSilence> {
  return apiFetch<AlertSilence>('/api/v1/alerts/silences', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** DELETE /api/v1/alerts/silences/{id} — revoke early; the row is kept for audit. */
export function deleteAlertSilence(id: number): Promise<{ message: string }> {
  return apiFetch<{ message: string }>(`/api/v1/alerts/silences/${id}`, { method: 'DELETE' });
}

/** GET /api/v1/alerts/acknowledgements?env={id}. */
export function listAlertAcknowledgements(opts?: { env?: number }): Promise<AlertAcknowledgement[]> {
  const params = new URLSearchParams();
  if (opts?.env !== undefined) params.set('env', String(opts.env));
  const qs = params.toString();
  return apiFetch<AlertAcknowledgement[]>(`/api/v1/alerts/acknowledgements${qs ? `?${qs}` : ''}`);
}

/** POST /api/v1/alerts/acknowledgements. Returns 201 with the created row. */
export function createAlertAcknowledgement(
  body: AlertAcknowledgementRequest,
): Promise<AlertAcknowledgement> {
  return apiFetch<AlertAcknowledgement>('/api/v1/alerts/acknowledgements', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** DELETE /api/v1/alerts/acknowledgements/{id} — clear early; the row is kept for audit. */
export function deleteAlertAcknowledgement(id: number): Promise<{ message: string }> {
  return apiFetch<{ message: string }>(`/api/v1/alerts/acknowledgements/${id}`, { method: 'DELETE' });
}
