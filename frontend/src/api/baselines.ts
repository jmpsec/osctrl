/**
 * Baseline drift detection API client (--baseline-enabled).
 *
 * The routes are not registered when the feature is off (404); the SPA only
 * calls them when features.baselines is true. Shapes mirror pkg/baselines.
 */
import { apiFetch } from './client';

export type BaselineStatus = 'baseline' | 'drifted' | 'unknown';
/** Overall status of one node: 'none' when no enabled baseline applies. */
export type DriftStatus = BaselineStatus | 'none';
/** Whether the environment schedule collects the baseline query. */
export type Collection = 'ok' | 'not_snapshot' | 'missing';
/** Allowed values per column; a value ending in * matches by prefix. */
export type Expected = Record<string, string[]>;

export interface BaselineCounts {
  baseline: number;
  drifted: number;
  unknown: number;
}

export interface Baseline {
  id: number;
  name: string;
  environment_id: number;
  tag_id: number;
  category: string;
  query: string;
  expected: Expected;
  max_age_minutes: number;
  enabled: boolean;
  revision: number;
  created_by: string;
  created_at: string;
  updated_at: string;
  collection: Collection;
  counts: BaselineCounts;
}

export interface BaselineRequest {
  name: string;
  tag_id: number;
  category: string;
  expected: Expected;
  max_age_minutes: number;
  enabled?: boolean;
}

export interface Difference {
  column: string;
  found: string;
  expected: string[];
}

export interface BaselineNodeStatus {
  baseline_id?: number;
  baseline_name?: string;
  node_id: number;
  uuid: string;
  hostname: string;
  status: BaselineStatus;
  reason?: string;
  differences?: Difference[];
  drifted_since?: string;
  collected_at?: string;
}

export interface BaselineNodesPage {
  items: BaselineNodeStatus[];
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
}

export interface NodeDrift {
  status: DriftStatus;
  baselines: BaselineNodeStatus[];
}

/** Latest stored result of a baseline query on a node. Rows are node-reported data. */
export interface BaselineEvidence {
  category: string;
  collected_at: string | null;
  received_at: string;
  oversized: boolean;
  rows: unknown;
}

const base = (env: string) => `/api/v1/baselines/${encodeURIComponent(env)}`;
const nodePath = (env: string, uuid: string) =>
  `/api/v1/nodes/${encodeURIComponent(env)}/node/${encodeURIComponent(uuid)}`;
const json = (method: string, body: unknown): RequestInit => ({
  method,
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});

export function listBaselines(env: string): Promise<Baseline[]> {
  return apiFetch<Baseline[]>(base(env));
}

export function getBaseline(env: string, id: number): Promise<Baseline> {
  return apiFetch<Baseline>(`${base(env)}/${id}`);
}

export function createBaseline(env: string, body: BaselineRequest): Promise<Baseline> {
  return apiFetch<Baseline>(base(env), json('POST', body));
}

export function updateBaseline(env: string, id: number, body: BaselineRequest): Promise<Baseline> {
  return apiFetch<Baseline>(`${base(env)}/${id}`, json('PATCH', body));
}

export function deleteBaseline(env: string, id: number): Promise<void> {
  return apiFetch<void>(`${base(env)}/${id}`, { method: 'DELETE' });
}

export function listBaselineNodes(
  env: string,
  id: number,
  p: { status?: BaselineStatus; page?: number; page_size?: number } = {},
): Promise<BaselineNodesPage> {
  const params = new URLSearchParams();
  if (p.status) params.set('status', p.status);
  if (p.page != null) params.set('page', String(p.page));
  if (p.page_size != null) params.set('page_size', String(p.page_size));
  const qs = params.toString();
  return apiFetch<BaselineNodesPage>(`${base(env)}/${id}/nodes${qs ? `?${qs}` : ''}`);
}

export function getNodeDrift(env: string, uuid: string): Promise<NodeDrift> {
  return apiFetch<NodeDrift>(`${nodePath(env, uuid)}/drift`);
}

export function getNodeBaselineEvidence(env: string, uuid: string, category: string): Promise<BaselineEvidence> {
  return apiFetch<BaselineEvidence>(`${nodePath(env, uuid)}/baseline-evidence/${encodeURIComponent(category)}`);
}
