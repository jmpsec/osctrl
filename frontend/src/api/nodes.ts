import { apiFetch } from './client';
import type { NodeConfig, NodeConfigRequest, NodeFlags, NodeFlagsRequest, NodePosture, PostureProfile, PostureScore } from './types';
import type {
  NodesPagedResponse,
  OsqueryNode,
  NodeLogsResponse,
  NodeStatus,
  NodeSort,
  SortDir,
} from './types';

/** Platform-bucket filter values accepted by GET /api/v1/nodes/{env}. */
export type NodePlatform = 'linux' | 'darwin' | 'windows' | 'other';

export interface ListNodesParams {
  env: string;
  status?: NodeStatus;
  q?: string;
  sort?: NodeSort;
  dir?: SortDir;
  page?: number;
  pageSize?: number;
  /** Narrow to one platform bucket. Empty / omitted means "all". */
  platform?: NodePlatform;
  /** Only nodes drifted from a baseline (needs features.baselines). */
  drifted?: boolean;
}

export function listNodes(p: ListNodesParams): Promise<NodesPagedResponse> {
  const params = new URLSearchParams();
  if (p.status && p.status !== 'all') params.set('status', p.status);
  if (p.q) params.set('q', p.q);
  if (p.sort) params.set('sort', p.sort);
  if (p.dir) params.set('dir', p.dir);
  if (p.page != null) params.set('page', String(p.page));
  if (p.pageSize != null) params.set('page_size', String(p.pageSize));
  if (p.platform) params.set('platform', p.platform);
  if (p.drifted) params.set('drifted', 'true');

  const qs = params.toString();
  return apiFetch<NodesPagedResponse>(
    `/api/v1/nodes/${encodeURIComponent(p.env)}${qs ? `?${qs}` : ''}`,
  );
}

/** What a saved view keeps: the node list's URL parameters without the page. */
export interface NodeViewFilters {
  status?: NodeStatus;
  q?: string;
  sort?: NodeSort;
  dir?: SortDir;
  platform?: NodePlatform;
  drifted?: boolean;
  page_size?: number;
}

export interface NodeView {
  id: number;
  name: string;
  /** Shown to everyone who can list the environment's nodes. */
  shared: boolean;
  creator: string;
  filters: NodeViewFilters;
  updated_at: string;
}

const nodeViewsURL = (env: string) => `/api/v1/nodes/${encodeURIComponent(env)}/views`;

/** GET /api/v1/nodes/{env}/views — the shared views and the user's own. */
export function listNodeViews(env: string): Promise<NodeView[]> {
  return apiFetch<NodeView[]>(nodeViewsURL(env));
}

/** PUT /api/v1/nodes/{env}/views — creates a view or replaces the one with that name. */
export function saveNodeView(env: string, view: Pick<NodeView, 'name' | 'shared' | 'filters'>): Promise<NodeView> {
  return apiFetch<NodeView>(nodeViewsURL(env), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(view),
  });
}

/** DELETE /api/v1/nodes/{env}/views/{id} */
export function deleteNodeView(env: string, id: number): Promise<{ message: string }> {
  return apiFetch<{ message: string }>(`${nodeViewsURL(env)}/${id}`, { method: 'DELETE' });
}

export function getNode(env: string, uuid: string): Promise<OsqueryNode> {
  return apiFetch<OsqueryNode>(
    `/api/v1/nodes/${encodeURIComponent(env)}/node/${encodeURIComponent(uuid)}`,
  );
}

/**
 * POST /api/v1/nodes/{env}/delete — archive + delete a node.
 *
 * The backend's ArchiveDeleteByUUID always snapshots the node into the
 * archive table before removing the live row, so the data is recoverable
 * via the archive tables even though the row disappears from the active
 * nodes list. AdminLevel-gated server-side.
 */
export function deleteNode(env: string, uuid: string): Promise<{ message: string }> {
  return apiFetch<{ message: string }>(
    `/api/v1/nodes/${encodeURIComponent(env)}/delete`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ uuid }),
    },
  );
}

/** What became of one of the nodes to archive. `ready` is a preview only. */
export interface ArchiveResult {
  uuid: string;
  hostname: string;
  last_seen: string;
  /** It still checks in, so it will enroll again. */
  active: boolean;
  status: 'ready' | 'archived' | 'not_found' | 'failed';
}

/** POST /api/v1/nodes/{env}/archive — up to 500 nodes; a preview changes nothing. */
export function archiveNodes(env: string, uuids: string[], preview: boolean): Promise<ArchiveResult[]> {
  return apiFetch<ArchiveResult[]>(`/api/v1/nodes/${encodeURIComponent(env)}/archive`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ uuids, preview }),
  });
}

export function listNodeLogs(
  env: string,
  uuid: string,
  type: 'status' | 'result',
  limit?: number,
  since?: string,
  q?: string,
  severity?: string,
): Promise<NodeLogsResponse> {
  const params = new URLSearchParams();
  if (limit != null) params.set('limit', String(limit));
  if (since) params.set('since', since);
  // Free-text search (substring, case-insensitive) — server-side LIKE
  // against the human-readable columns: status rows match against
  // line/message/filename; result rows match against name/action/columns.
  // Empty string is treated as "no filter" by the API.
  if (q && q.trim()) params.set('q', q.trim());
  // Severity filter for status logs only (0=info, 1=warning, 2=error).
  // Ignored by the backend for result logs.
  if (severity) params.set('severity', severity);

  const qs = params.toString();
  return apiFetch<NodeLogsResponse>(
    `/api/v1/logs/${encodeURIComponent(type)}/${encodeURIComponent(env)}/${encodeURIComponent(uuid)}${qs ? `?${qs}` : ''}`,
  );
}

export function getNodePosture(env: string, uuid: string): Promise<NodePosture[]> {
  return apiFetch<NodePosture[]>(
    `/api/v1/nodes/${encodeURIComponent(env)}/node/${encodeURIComponent(uuid)}/posture`,
  );
}

export function getPostureProfiles(): Promise<PostureProfile[]> {
  return apiFetch<PostureProfile[]>('/api/v1/posture/profiles');
}

export function getPostureProfile(id: string): Promise<PostureProfile> {
  return apiFetch<PostureProfile>(`/api/v1/posture/profiles/${encodeURIComponent(id)}`);
}

export function getNodePostureScore(env: string, uuid: string): Promise<PostureScore> {
  return apiFetch<PostureScore>(
    `/api/v1/nodes/${encodeURIComponent(env)}/node/${encodeURIComponent(uuid)}/posture/score`,
  );
}

function nodeConfigPath(env: string, uuid: string): string {
  return `/api/v1/nodes/${encodeURIComponent(env)}/node/${encodeURIComponent(uuid)}/config`;
}

export function getNodeConfig(env: string, uuid: string): Promise<NodeConfig> {
  return apiFetch<NodeConfig>(nodeConfigPath(env, uuid));
}

export function putNodeConfig(env: string, uuid: string, body: NodeConfigRequest): Promise<NodeConfig> {
  return apiFetch<NodeConfig>(nodeConfigPath(env, uuid), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

export function deleteNodeConfig(env: string, uuid: string): Promise<NodeConfig> {
  return apiFetch<NodeConfig>(nodeConfigPath(env, uuid), { method: 'DELETE' });
}

function nodeFlagsPath(env: string, uuid: string): string {
  return `/api/v1/nodes/${encodeURIComponent(env)}/node/${encodeURIComponent(uuid)}/flags`;
}

export function getNodeFlags(env: string, uuid: string): Promise<NodeFlags> {
  return apiFetch<NodeFlags>(nodeFlagsPath(env, uuid));
}

export function putNodeFlags(env: string, uuid: string, body: NodeFlagsRequest): Promise<NodeFlags> {
  return apiFetch<NodeFlags>(nodeFlagsPath(env, uuid), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

export function deleteNodeFlags(env: string, uuid: string): Promise<NodeFlags> {
  return apiFetch<NodeFlags>(nodeFlagsPath(env, uuid), { method: 'DELETE' });
}
