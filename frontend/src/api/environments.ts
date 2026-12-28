/**
 * Environments API client.
 *
 * GET /api/v1/environments returns the raw env list (super-admin only).
 * CRUD + per-section config + intervals + expiration are additions.
 */
import { apiFetch } from './client';
import type { ConfigVersion, ScheduleResults, ScheduleStatus, SensitivePath, SensitivePathRequest } from './types';

/**
 * TLSEnvironment — full storage shape returned by the API. Mirrors
 * pkg/environments.TLSEnvironment's snake_case JSON tags.
 */
export interface TLSEnvironment {
  id: number;
  created_at: string;
  updated_at: string;
  uuid: string;
  name: string;
  hostname: string;
  secret: string;
  enroll_secret_path: string;
  enroll_expire: string;
  remove_secret_path: string;
  remove_expire: string;
  type: string;
  deb_package: string;
  rpm_package: string;
  msi_package: string;
  pkg_package: string;
  debug_http: boolean;
  icon: string;
  options: string;
  schedule: string;
  packs: string;
  decorators: string;
  atc: string;
  configuration: string;
  flags: string;
  certificate: string;
  config_tls: boolean;
  config_interval: number;
  logging_tls: boolean;
  log_interval: number;
  query_tls: boolean;
  query_interval: number;
  carves_tls: boolean;
  enroll_path: string;
  log_path: string;
  config_path: string;
  query_read_path: string;
  query_write_path: string;
  carver_init_path: string;
  carver_block_path: string;
  accept_enrolls: boolean;
  user_id: number;
}

export interface EnvCreateRequest {
  name: string;
  hostname: string;
  type?: string;
  icon?: string;
}

export interface EnvUpdateRequest {
  name?: string;
  hostname?: string;
  type?: string;
  icon?: string;
  debug_http?: boolean;
  accept_enrolls?: boolean;
}

export interface EnvConfigResponse {
  options: string;
  schedule: string;
  packs: string;
  decorators: string;
  atc: string;
  flags: string;
  warnings?: QueryWarning[];
}

/** A scheduled or pack query osquery may not be able to run. It is saved anyway. */
export interface QueryWarning {
  section: 'schedule' | 'packs';
  pack?: string;
  query?: string;
  problem: string;
}

export interface EnvConfigPatchRequest {
  options?: string;
  schedule?: string;
  packs?: string;
  decorators?: string;
  atc?: string;
  flags?: string;
}

export interface EnvIntervalsPatchRequest {
  config_interval?: number;
  log_interval?: number;
  query_interval?: number;
}

export type EnvExpirationAction = 'extend' | 'expire' | 'rotate' | 'not-expire';

export interface EnvExpirationPatchRequest {
  action: EnvExpirationAction;
}

/** GET /api/v1/environments — list every environment (super-admin). */
export function listEnvironments(): Promise<TLSEnvironment[]> {
  return apiFetch<TLSEnvironment[]>('/api/v1/environments');
}

/** GET /api/v1/environments/{env} — single env (user-level permission). */
export function getEnvironment(env: string): Promise<TLSEnvironment> {
  return apiFetch<TLSEnvironment>(`/api/v1/environments/${encodeURIComponent(env)}`);
}

export interface EnvironmentInactiveHours {
  override_hours: number | null;
  inactive_hours: number;
  source: 'environment' | 'global' | 'default';
}

export function getEnvironmentInactiveHours(env: string): Promise<EnvironmentInactiveHours> {
  return apiFetch<EnvironmentInactiveHours>(`/api/v1/environments/inactive-hours/${encodeURIComponent(env)}`);
}

export function setEnvironmentInactiveHours(env: string, hours: number): Promise<EnvironmentInactiveHours> {
  return apiFetch<EnvironmentInactiveHours>(`/api/v1/environments/inactive-hours/${encodeURIComponent(env)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ inactive_hours: hours }),
  });
}

export function resetEnvironmentInactiveHours(env: string): Promise<EnvironmentInactiveHours> {
  return apiFetch<EnvironmentInactiveHours>(`/api/v1/environments/inactive-hours/${encodeURIComponent(env)}`, {
    method: 'DELETE',
  });
}

/** The auto-archive policy of an environment and its effect now. 0 days is off. */
export interface AutoArchive {
  days: number;
  stale_nodes: number;
  paused: boolean;
}

const autoArchiveURL = (env: string) => `/api/v1/environments/auto-archive/${encodeURIComponent(env)}`;

/** GET /api/v1/environments/auto-archive/{env} — the saved policy, or a preview of another number of days. */
export function getAutoArchive(env: string, previewDays?: number): Promise<AutoArchive> {
  return apiFetch<AutoArchive>(autoArchiveURL(env) + (previewDays ? `?days=${previewDays}` : ''));
}

/** PUT /api/v1/environments/auto-archive/{env} — 7 to 3650 days, or 0 for off. */
export function setAutoArchive(env: string, days: number): Promise<AutoArchive> {
  return apiFetch<AutoArchive>(autoArchiveURL(env), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ days }),
  });
}

/** POST /api/v1/environments — create. */
export function createEnvironment(body: EnvCreateRequest): Promise<TLSEnvironment> {
  return apiFetch<TLSEnvironment>('/api/v1/environments', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** PATCH /api/v1/environments/{env} — partial update. */
export function updateEnvironment(
  env: string,
  body: EnvUpdateRequest,
): Promise<TLSEnvironment> {
  return apiFetch<TLSEnvironment>(`/api/v1/environments/${encodeURIComponent(env)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** DELETE /api/v1/environments/{env}. */
export function deleteEnvironment(env: string): Promise<{ message: string }> {
  return apiFetch<{ message: string }>(`/api/v1/environments/${encodeURIComponent(env)}`, {
    method: 'DELETE',
  });
}

/** GET /api/v1/environments/config/{env} — six osquery config sections. */
export function getEnvironmentConfig(env: string): Promise<EnvConfigResponse> {
  return apiFetch<EnvConfigResponse>(
    `/api/v1/environments/config/${encodeURIComponent(env)}`,
  );
}

/**
 * GET /api/v1/environments/{env}/configuration/assembled
 *
 * Returns the env's options + schedule + packs + decorators + ATC
 * recomposed into the canonical osquery configuration blob — same bytes
 * the TLS endpoint serves agents. Backend re-runs RefreshConfiguration
 * before reading, so the result is always fresh.
 */
export function getEnvironmentAssembledConfig(env: string): Promise<{ data: string }> {
  return apiFetch<{ data: string }>(
    `/api/v1/environments/${encodeURIComponent(env)}/configuration/assembled`,
  );
}

/** PATCH /api/v1/environments/config/{env} — atomic JSON-validated patch. */
export function patchEnvironmentConfig(
  env: string,
  body: EnvConfigPatchRequest,
): Promise<EnvConfigResponse> {
  return apiFetch<EnvConfigResponse>(
    `/api/v1/environments/config/${encodeURIComponent(env)}`,
    {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
  );
}

const configVersionsURL = (env: string) => `/api/v1/environments/config-versions/${encodeURIComponent(env)}`;

/** GET /api/v1/environments/config-versions/{env} — configuration history, newest first, without content. */
export function listConfigVersions(env: string): Promise<ConfigVersion[]> {
  return apiFetch<ConfigVersion[]>(configVersionsURL(env));
}

/** GET /api/v1/environments/config-versions/{env}/version/{id} — one version with its content. */
export function getConfigVersion(env: string, id: number): Promise<ConfigVersion> {
  return apiFetch<ConfigVersion>(`${configVersionsURL(env)}/version/${id}`);
}

/** POST /api/v1/environments/config-versions/{env}/version/{id}/restore — make a version current again. */
export function restoreConfigVersion(env: string, id: number): Promise<EnvConfigResponse> {
  return apiFetch<EnvConfigResponse>(`${configVersionsURL(env)}/version/${id}/restore`, { method: 'POST' });
}

/** GET /api/v1/environments/schedule-status/{env} — how each scheduled query did over the last hours. */
export function getScheduleStatus(env: string, hours: number): Promise<ScheduleStatus> {
  return apiFetch<ScheduleStatus>(`/api/v1/environments/schedule-status/${encodeURIComponent(env)}?hours=${hours}`);
}

/** GET /api/v1/environments/schedule-results/{env} — a page of one scheduled query's results, newest first. */
export function getScheduleResults(env: string, query: { pack?: string; query: string }, hours: number, before: number): Promise<ScheduleResults> {
  const params = new URLSearchParams({ query: query.query, hours: String(hours) });
  if (query.pack) params.set('pack', query.pack);
  if (before) params.set('before', String(before));
  return apiFetch<ScheduleResults>(`/api/v1/environments/schedule-results/${encodeURIComponent(env)}?${params}`);
}

/** PATCH /api/v1/environments/intervals/{env} — config/log/query pull intervals. */
export function patchEnvironmentIntervals(
  env: string,
  body: EnvIntervalsPatchRequest,
): Promise<TLSEnvironment> {
  return apiFetch<TLSEnvironment>(
    `/api/v1/environments/intervals/${encodeURIComponent(env)}`,
    {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
  );
}

/** PATCH /api/v1/environments/expiration/{env} — extend/expire/rotate/not-expire. */
export function patchEnvironmentExpiration(
  env: string,
  body: EnvExpirationPatchRequest,
): Promise<TLSEnvironment> {
  return apiFetch<TLSEnvironment>(
    `/api/v1/environments/expiration/${encodeURIComponent(env)}`,
    {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
  );
}

// ── Environment packages (multi-architecture) ─────────────────────────────

/** Wire shape matching pkg/environments.EnvironmentPackage. */
export interface EnvironmentPackage {
  id: number;
  created_at: string;
  updated_at: string;
  environment_id: number;
  type: string;
  architecture: string;
  url: string;
  is_default: boolean;
}

/** GET /api/v1/environments/packages/{env} — list all packages. */
export function listEnvPackages(env: string): Promise<EnvironmentPackage[]> {
  return apiFetch<EnvironmentPackage[]>(
    `/api/v1/environments/packages/${encodeURIComponent(env)}`,
  );
}

export interface AddPackageRequest {
  type: string;
  architecture: string;
  url: string;
  is_default: boolean;
}

/** POST /api/v1/environments/packages/{env} — add a package. */
export function addEnvPackage(
  env: string,
  body: AddPackageRequest,
): Promise<EnvironmentPackage> {
  return apiFetch<EnvironmentPackage>(
    `/api/v1/environments/packages/${encodeURIComponent(env)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
  );
}

/** DELETE /api/v1/environments/packages/{env}/{id} — remove a package. */
export function removeEnvPackage(env: string, id: number): Promise<void> {
  return apiFetch<void>(
    `/api/v1/environments/packages/${encodeURIComponent(env)}/${id}`,
    { method: 'DELETE' },
  );
}

/** PATCH /api/v1/environments/packages/{env}/{id} — update a package URL. */
export function updateEnvPackage(
  env: string,
  id: number,
  url: string,
): Promise<EnvironmentPackage> {
  return apiFetch<EnvironmentPackage>(
    `/api/v1/environments/packages/${encodeURIComponent(env)}/${id}`,
    {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    },
  );
}

/** GET /api/v1/environments/sensitive-paths/{env} — carve paths hidden from users below full carve tier. */
export function listSensitivePaths(env: string): Promise<SensitivePath[]> {
  return apiFetch<SensitivePath[]>(`/api/v1/environments/sensitive-paths/${encodeURIComponent(env)}`);
}

/** POST /api/v1/environments/sensitive-paths/{env} — add a sensitive path. */
export function addSensitivePath(env: string, body: SensitivePathRequest): Promise<SensitivePath> {
  return apiFetch<SensitivePath>(`/api/v1/environments/sensitive-paths/${encodeURIComponent(env)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** DELETE /api/v1/environments/sensitive-paths/{env}/{id} — remove a sensitive path. */
export function deleteSensitivePath(env: string, id: number): Promise<void> {
  return apiFetch<void>(`/api/v1/environments/sensitive-paths/${encodeURIComponent(env)}/${id}`, {
    method: 'DELETE',
  });
}
