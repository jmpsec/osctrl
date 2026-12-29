/**
 * Shared API types for the osctrl React admin.
 * Snake_case fields match the JSON returned by osctrl-api.
 */

/**
 * Enrichment block returned by GET /api/v1/nodes/{env}/node/{uuid} and on
 * each row in GET /api/v1/nodes/{env}. Parsed and sanitized from the
 * `RawEnrollment` JSON blob that osquery sends during enroll — the enroll
 * secret is deliberately excluded. Every field is optional because nodes
 * with empty / malformed raw enrollments simply don't have this object.
 *
 * Mirrors pkg/types.NodeEnrichment on the Go side.
 */
export interface NodeSystemInfo {
  hardware_vendor?: string;
  hardware_model?: string;
  hardware_version?: string;
  hardware_serial?: string;
  cpu_brand?: string;
  cpu_type?: string;
  cpu_subtype?: string;
  cpu_physical_cores?: string;
  cpu_logical_cores?: string;
  physical_memory?: string;
  computer_name?: string;
  local_hostname?: string;
}

export interface NodeBIOSInfo {
  vendor?: string;
  version?: string;
  date?: string;
  revision?: string;
  address?: string;
  size?: string;
  volume_size?: string;
}

export interface NodeOSInfo {
  name?: string;
  version?: string;
  codename?: string;
  major?: string;
  minor?: string;
  patch?: string;
  platform?: string;
  platform_like?: string;
}

export interface NodeOsqueryRuntime {
  version?: string;
  build_platform?: string;
  build_distro?: string;
  extensions?: string;
  start_time?: string;
  config_valid?: string;
}

export interface NodeEnrichment {
  system?: NodeSystemInfo;
  bios?: NodeBIOSInfo;
  os?: NodeOSInfo;
  osquery?: NodeOsqueryRuntime;
}

export interface NodeUptime {
  days: number;
  hours: number;
  minutes: number;
  seconds: number;
  total_seconds?: number;
  last_seen?: string;
}

export interface NodePostureSummary {
  risk_level?: string;
}

export type NodeHealthStatus = 'healthy' | 'attention' | 'at_risk' | 'offline' | 'unknown';

export interface NodeHealth {
  status?: NodeHealthStatus;
  reason?: string;
  signals?: string[];
}

export interface OsqueryNode {
  id: number;
  created_at: string;
  updated_at: string;
  node_key?: string;
  uuid: string;
  platform: string;
  platform_version: string;
  osquery_version: string;
  hostname: string;
  localname: string;
  ip_address: string;
  username: string;
  osquery_user: string;
  environment: string;
  cpu: string;
  memory: string;
  hardware_serial: string;
  daemon_hash: string;
  config_hash: string;
  bytes_received: number;
  last_seen: string;
  user_id: number;
  environment_id: number;
  extra_data: string;
  /** ISO 3166-1 alpha-2 country code from GeoIP, or empty. */
  country_code?: string;
  /** Optional enrichment parsed server-side from RawEnrollment (no secrets). */
  system_info?: NodeEnrichment;
  /** Optional uptime populated from the latest posture uptime result. */
  uptime?: NodeUptime;
  /** Optional posture summary populated when posture is enabled. */
  posture?: NodePostureSummary;
  /** Environment-scoped tags currently attached to the node. */
  tags?: AdminTag[];
  /** Compact server-side triage calculation for list/detail surfaces. */
  health?: NodeHealth;
}

export type NodeStatus = 'all' | 'active' | 'inactive';
export type NodeSort =
  | 'uuid'
  | 'hostname'
  | 'localname'
  | 'ip'
  | 'platform'
  | 'version'
  | 'osquery'
  | 'lastseen'
  | 'firstseen';
export type SortDir = 'asc' | 'desc';

export interface NodesPagedResponse {
  items: OsqueryNode[];
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
}

export type NodeLogEntry = Record<string, unknown>;

export interface NodeLogsResponse {
  items: NodeLogEntry[];
  type: 'status' | 'result';
  uuid: string;
  env: string;
  since?: string;
  limit: number;
}

// ---------------------------------------------------------------------------
// Queries types
// ---------------------------------------------------------------------------

export interface DistributedQuery {
  id: number;
  created_at: string;
  updated_at: string;
  name: string;
  creator: string;
  query: string;
  expected: number;
  executions: number;
  errors: number;
  active: boolean;
  hidden: boolean;
  protected: boolean;
  completed: boolean;
  deleted: boolean;
  expired: boolean;
  type: string;
  path: string;
  environment_id: number;
  extra_data: string;
  expiration: string;
  target: string;
  carve_status?: string;
  /**
   * Targets the query was launched against — populated by
   * GET /queries/{env}/{name}; list endpoints leave it out so it may
   * be undefined depending on the call site.
   */
  targets?: QueryTargetRow[];
}

export interface QueryTargetRow {
  type: string;
  value: string;
}

export interface QueriesPagedResponse {
  items: DistributedQuery[];
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
}

export type QueryResultRow = Record<string, unknown>;

export interface QueryResultItem {
  id: number;
  created_at: string;
  uuid: string;
  environment: string;
  name: string;
  data: string;
  status: number;
}

export interface QueryResultsResponse {
  items: QueryResultItem[];
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
  since?: string;
}

export type QueryTarget =
  | 'all'
  | 'all-full'
  | 'active'
  | 'completed'
  | 'expired'
  | 'saved'
  | 'hidden-completed'
  | 'deleted'
  | 'hidden';

export type QuerySortColumn =
  | 'name'
  | 'creator'
  | 'created'
  | 'type'
  | 'expected'
  | 'executions'
  | 'errors';

// ---------------------------------------------------------------------------
// Console types
// ---------------------------------------------------------------------------

export type ConsoleCommandStatus = 'queued' | 'delivered' | 'completed' | 'error' | 'expired';

export interface ConsoleSession {
  id: number;
  created_at: string;
  updated_at: string;
  environment_id: number;
  node_id: number;
  node_uuid: string;
  creator: string;
  cwd: string;
  platform: string;
  active: boolean;
  closed_at?: string;
}

export interface ConsoleNodeInfo {
  ip_address: string;
  osquery_user: string;
  osquery_version: string;
  platform: string;
  platform_version: string;
}

export interface ConsoleCommand {
  id: number;
  created_at: string;
  updated_at: string;
  session_id: number;
  input: string;
  translated_sql?: string;
  distributed_query_name?: string;
  status: ConsoleCommandStatus;
  error?: string;
  priming?: boolean;
  delivered_at?: string;
  completed_at?: string;
  expired_at?: string;
  /** When the backing distributed query expires (server-computed); used to
   *  bound polling instead of a fixed budget. */
  expires_at?: string;
}

export interface ParsedConsoleCommand {
  kind: 'local' | 'remote' | 'carve' | 'mode' | 'exit-mode';
  command: string;
  mode?: string;
  path?: string;
  sql?: string;
  output?: string;
  message?: string;
}

export type ConsoleResultRow = Record<string, unknown>;

export interface ConsoleHistoryEntry {
  command: ConsoleCommand;
  results: ConsoleResultRow[];
}

export interface ConsoleSessionResponse {
  session: ConsoleSession;
  history: ConsoleHistoryEntry[];
  node_info?: ConsoleNodeInfo;
  /** Priming metadata command dispatched at session open; poll its
   *  command show/results endpoints to render live osquery_info. */
  priming?: ConsoleCommand;
  /** Console command reference, printed once warm-up completes. */
  help?: string;
}

// ---------------------------------------------------------------------------
// File explorer types
// ---------------------------------------------------------------------------

export type FileExplorerRequestStatus = 'queued' | 'completed' | 'error' | 'expired';
export type FileExplorerAction = 'list' | 'stat' | 'priming';

export interface FileExplorerSession {
  id: number;
  created_at: string;
  updated_at: string;
  environment_id: number;
  node_id: number;
  node_uuid: string;
  creator: string;
  platform: string;
  root: string;
  active: boolean;
  closed_at?: string;
}

export interface FileExplorerRequest {
  id: number;
  created_at: string;
  updated_at: string;
  session_id: number;
  action: FileExplorerAction;
  path: string;
  translated_sql?: string;
  distributed_query_name?: string;
  status: FileExplorerRequestStatus;
  error?: string;
  priming?: boolean;
  completed_at?: string;
  expired_at?: string;
  /** When the backing distributed query expires (server-computed); used to
   *  bound polling instead of a fixed budget. */
  expires_at?: string;
}

export interface FileExplorerEntry {
  path: string;
  filename: string;
  directory: string;
  type: string;
  size?: number;
  mode?: string;
  uid?: string;
  gid?: string;
  mtime?: number;
  atime?: number;
  ctime?: number;
}

export interface FileExplorerSessionResponse {
  session: FileExplorerSession;
  node_info?: ConsoleNodeInfo;
  /** Priming metadata request dispatched at session open; poll its
   *  request show/metadata endpoints to render live osquery_info. */
  priming?: FileExplorerRequest;
}

/** Raw osquery_info row returned by the priming metadata request. */
export type FileExplorerMetadataRow = Record<string, unknown>;

// ---------------------------------------------------------------------------
// Saved queries
// ---------------------------------------------------------------------------

export interface SavedQuery {
  id: number;
  created_at: string;
  updated_at: string;
  name: string;
  creator: string;
  query: string;
  environment_id: number;
  extra_data?: string;
}

export interface SavedQueriesPagedResponse {
  items: SavedQuery[];
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
}

export type SavedQuerySortColumn = 'name' | 'creator' | 'created' | 'updated';

// ---------------------------------------------------------------------------
// Carves
// ---------------------------------------------------------------------------

// The list of carve queries reuses the DistributedQuery shape — same backing
// table. Items in CarvesPagedResponse are rows where type === 'carve'.
export interface CarvesPagedResponse {
  items: DistributedQuery[];
  page: number;
  page_size: number;
  total_items: number;
  total_pages: number;
}

export interface CarveFile {
  carve_id: string;
  session_id: string;
  uuid: string;
  path: string;
  status: string;
  carve_size: number;
  block_size: number;
  total_blocks: number;
  completed_blocks: number;
  archived: boolean;
  created_at: string;
  completed_at: string;
}

export interface CarveDetail {
  query: DistributedQuery;
  files: CarveFile[];
}

// Carves share the same set of targets as queries — they are also
// DistributedQuery rows, just with type=carve.
export type CarveTarget = QueryTarget;

// Carves expose the same sortable columns as queries; the package layer
// reuses QuerySortableColumns. Errors/expected/executions are still valid
// because the underlying rows are DistributedQuery records.
export type CarveSortColumn = QuerySortColumn;

// ---------------------------------------------------------------------------
// Tags
// ---------------------------------------------------------------------------

export interface AdminTag {
  id: number;
  created_at: string;
  updated_at: string;
  name: string;
  description: string;
  color: string;
  icon: string;
  created_by: string;
  custom_tag: string;
  auto_tag: boolean;
  environment_id: number;
  tag_type: number;
  cohort: boolean;
  sensitive?: boolean;
}

export interface TagsActionRequest {
  name: string;
  description?: string;
  color?: string;
  icon?: string;
  tagtype?: number;
  custom?: string;
  sensitive?: boolean;
}

export interface SensitivePath {
  id: number;
  created_at: string;
  updated_at: string;
  environment_id: number;
  path: string;
  created_by: string;
}

/** How one scheduled or pack query did on the hosts of its environment. */
export interface ScheduledQueryStatus {
  /** Absent for a query of the schedule. */
  pack?: string;
  query: string;
  interval: number;
  /** Sends a result on every run; the others only when something changed. */
  snapshot: boolean;
  /** Percentage of hosts that run it; absent for all. */
  shard?: number;
  /** Only hosts with any of these tags get it; absent for every host. */
  tags?: string[];
  /** Hosts that can run it, going by tags, platform and osquery version. */
  hosts: number;
  reporting: number;
  last_result?: string;
  failing: number;
  last_error?: string;
  last_error_at?: string;
}

export interface ScheduleStatus {
  since: string;
  /** False when the database holds no logs of these hosts, so the counts say nothing. */
  has_logs: boolean;
  queries: ScheduledQueryStatus[];
}

/** One result a host sent for a scheduled query. */
export interface ScheduledQueryResult {
  id: number;
  created_at: string;
  uuid: string;
  /** Empty for a host that is no longer enrolled. */
  hostname: string;
  action: string;
  /** The first rows only; total_rows counts them all. */
  rows: Record<string, unknown>[];
  total_rows: number;
}

export interface ScheduleResults {
  items: ScheduledQueryResult[];
  /** Pass as before to get the next page; 0 when there is none. */
  next: number;
}

/** One recorded osquery configuration of an environment. Lists leave the sections out. */
export interface ConfigVersion {
  id: number;
  created_at: string;
  environment_id: number;
  /** Empty when the state was found already in place. */
  username: string;
  /** Comma-separated sections that differ from the version before. */
  changed: string;
  /** Version this one brought back, 0 for an edit. */
  restored_from: number;
  options?: string;
  schedule?: string;
  packs?: string;
  decorators?: string;
  atc?: string;
}

export interface SensitivePathRequest {
  path: string;
}

// ---------------------------------------------------------------------------
// Users + permissions
// ---------------------------------------------------------------------------

export interface AdminUser {
  id: number;
  created_at: string;
  updated_at: string;
  username: string;
  email: string;
  fullname: string;
  token_expire: string;
  admin: boolean;
  user_admin: boolean;
  env_manager: boolean;
  read_only_admin: boolean;
  alert_admin: boolean;
  service: boolean;
  uuid: string;
  last_ip_address: string;
  last_user_agent: string;
  last_access: string;
  last_token_use: string;
  environment_id: number;
  // Empty / undefined for the password-login path (default).
  // "oidc" or "saml" for users JIT-provisioned through the federated
  // callback, "scim" for SCIM-provisioned users that have not signed in
  // yet. Used by UsersPage to render the OIDC/SAML/SCIM badge.
  auth_source?: string;
  /** Cannot log in; SCIM sets it when the IdP deactivates the user. */
  disabled?: boolean;
}

export interface EnvAccess {
  user: boolean;
  query: boolean;
  carve: boolean;
  admin: boolean;
  query_tier?: 'none' | 'tags' | 'standard' | 'full';
  carve_tier?: 'none' | 'tags' | 'standard' | 'full';
  scope_tags?: number[];
}

export interface SetPermissionsRequest {
  env_uuid: string;
  access: EnvAccess;
}

// Response from GET /api/v1/users/{u}/permissions. Maps env UUID
// to the user's current EnvAccess; envs with no rows are omitted
// (treated as no access — the zero-value EnvAccess).
export interface GetPermissionsResponse {
  username: string;
  permissions: Record<string, EnvAccess>;
}

// Body for POST /api/v1/users/{u}/permissions/all — bulk
// permission set across every environment in the system.
export interface SetPermissionsAllRequest {
  access: EnvAccess;
}

// Response from POST /api/v1/users/{u}/permissions/all.
// updated == total on full success. On error, the api returns 5xx
// and the client falls back to the per-env loop.
export interface SetPermissionsAllResponse {
  updated: number;
  total: number;
  access: EnvAccess;
}

export interface TokenResponse {
  token: string;
  expires: string;
}

export interface UserMeResponse {
  username: string;
  email: string;
  fullname: string;
  admin: boolean;
  user_admin: boolean;
  env_manager: boolean;
  read_only_admin: boolean;
  alert_admin: boolean;
  service: boolean;
  uuid: string;
  token_expire: string;
  last_access: string;
  // UI language the operator picked (server-side, cross-device).
  // Empty means "no server preference" — the SPA uses its own detection.
  preferred_language: string;
  // env UUID → EnvAccess for the CURRENT user. Drives the SideNav's
  // per-env gating. Envs the user has no rows in are omitted; treat
  // absence as "no access" (zero-value EnvAccess).
  permissions: Record<string, EnvAccess>;
}

// ---------------------------------------------------------------------------
// osquery schema types
// ---------------------------------------------------------------------------

export interface OsqueryTableColumn {
  name: string;
  description: string;
  type: string;
  notes?: string;
  hidden?: boolean;
  required?: boolean;
  index?: boolean;
}

export interface OsqueryTable {
  name: string;
  description: string;
  url: string;
  platforms: string[];
  filter: string;
  evented?: boolean;
  cacheable?: boolean;
  notes?: string;
  examples?: string[];
  columns: OsqueryTableColumn[];
}

export interface NodePosture {
  id: number;
  created_at: string;
  updated_at: string;
  node_uuid: string;
  environment: string;
  category: string;
  query_name: string;
  row_count: number;
  summary: string;
  first_seen: string;
  last_seen: string;
}

export interface ProfileQuery {
  query_name?: string;
  query: string;
  interval: number;
  platform?: string;
  snapshot: boolean;
}

export interface PostureProfile {
  id: string;
  name: string;
  description: string;
  platform: string;
  queries: Record<string, ProfileQuery>;
}

export interface ControlResult {
  category: string;
  control_id: string;
  framework: string;
  title: string;
  description: string;
  status: string;
  severity: string;
  score: number;
  /**
   * Risk points this control would contribute if it failed outright (its
   * weight). Present regardless of status so a passing control can still
   * be renormalized against — see `$/features/nodes/postureScore.ts`.
   */
  max_score: number;
  detail: string;
}

export interface PostureScore {
  node_uuid: string;
  timestamp: string;
  total_score: number;
  risk_level: string;
  controls: ControlResult[] | null;
  pass_count: number;
  warn_count: number;
  fail_count: number;
}

/** Per-node osquery configuration override (GET/PUT/DELETE .../node/{uuid}/config). */
export interface NodeConfig {
  environment: string;
  override: string;
  applied: string;
  expires_at: string | null;
  expired: boolean;
  updated_by: string;
  updated_at: string | null;
}

export interface NodeConfigRequest {
  override: string;
  /** RFC3339; null/omitted for no expiry. */
  expires_at?: string | null;
}

/** Per-node osquery flags override (GET/PUT/DELETE .../node/{uuid}/flags). */
export interface NodeFlags {
  environment: string;
  override: string;
  applied: string;
  expires_at: string | null;
  expired: boolean;
  updated_by: string;
  updated_at: string | null;
  /** Flag names also set in the configuration's options (these can take precedence). */
  conflicts: string[];
  /** Null when no osctrld has been seen for this host. apply_error/apply_at are host-reported (untrusted). */
  osctrld: {
    /** Omitted when osctrld has reported but never fetched flags. */
    last_fetched_at?: string;
    apply_result: string;
    apply_error: string;
    apply_at: string | null;
    rejected_current: boolean;
    /** Host-reported health (untrusted text for the stage fields). */
    osquery_running?: boolean;
    down_since?: string;
    reported_at?: string;
    report_stale?: boolean;
    /** environment | last_known_good | exhausted; absent when none. */
    flags_stage?: string;
    /** restored | exhausted; absent when none. */
    extensions_stage?: string;
  } | null;
}

export interface NodeFlagsRequest {
  override: string;
  /** RFC3339; null/omitted for no expiry. */
  expires_at?: string | null;
}

// ---------------------------------------------------------------------------
// Extensions (osquery extension library; super admin only)
// ---------------------------------------------------------------------------

/** One extension binary for a platform/arch (wire shape of ExtensionFileView). */
export interface ExtensionFile {
  platform: string;
  arch: string;
  size: number;
  sha256: string;
  filename: string;
  updated_at: string;
  updated_by: string;
}

/** Wire shape of ExtensionView. `environments`/`nodes` count assignments. */
export interface Extension {
  id: number;
  name: string;
  description: string;
  version: string;
  command_execution: boolean;
  files: ExtensionFile[];
  environments: number;
  nodes: number;
  created_by: string;
  updated_at: string;
}

export interface ExtensionCreateRequest {
  name: string;
  description: string;
  version: string;
  command_execution: boolean;
}

export type ExtensionUpdateRequest = Partial<Omit<ExtensionCreateRequest, 'name'>>;

/** Wire shape of ExtensionSummary: a library entry as offered for assignment. */
export interface ExtensionSummary {
  id: number;
  name: string;
  description: string;
  version: string;
  command_execution: boolean;
  platforms: string[];
}

/** GET/PUT/DELETE /environments/extensions/{env}. `available` never has command-execution extensions. */
export interface EnvExtensions {
  assigned: ExtensionSummary[];
  available: ExtensionSummary[];
}

export interface NodeExtensionEffective {
  name: string;
  source: 'environment' | 'host';
  command_execution: boolean;
  platforms: string[];
  /** Whether a file exists for the host's platform. */
  available: boolean;
}

export interface NodeExtensionAssignment {
  extension_id: number;
  name: string;
  expires_at: string | null;
  expired: boolean;
  created_by: string;
  created_at: string;
}

/** Last status osctrld reported for one extension. Every field but reported_at is host-reported (untrusted). */
export interface NodeExtensionStatus {
  name: string;
  sha256: string;
  /** ok or rejected for an install or update; removed or kept for a removal that worked or failed. */
  result: string;
  error: string;
  at: string | null;
  reported_at: string;
  /** Set by osctrl: a command-execution extension osctrld reported kept while the host has no unexpired assignment for it. */
  lingering?: boolean;
}

export interface NodeExtensions {
  effective: NodeExtensionEffective[] | null;
  assignments: NodeExtensionAssignment[] | null;
  status: NodeExtensionStatus[] | null;
  /** Command-execution extensions that can be assigned; null unless the caller is a super admin. */
  library: ExtensionSummary[] | null;
}

// ---------------------------------------------------------------------------
// Osquery versions (library: super admin; target: environment admin; pin: node)
// ---------------------------------------------------------------------------

/** Wire shape of OsqueryVersionEntry: the SHA-256 of one official package. */
export interface OsqueryVersionEntry {
  platform: string;
  arch: string;
  format: string;
  sha256: string;
  created_by: string;
  created_at: string;
}

/** Wire shape of OsqueryVersionView. */
export interface OsqueryVersion {
  version: string;
  entries: OsqueryVersionEntry[];
  in_use: boolean;
}

export interface OsqueryEntryRequest {
  platform: string;
  arch: string;
  format: string;
  sha256: string;
}

export interface OsqueryTarget {
  version: string;
  request_id: string;
  updated_by: string;
  updated_at: string;
}

export interface OsqueryVersionHostCount {
  version: string;
  count: number;
}

/** Wire shape of EnvOsqueryResponse. */
export interface EnvOsquery {
  target: OsqueryTarget | null;
  counts: OsqueryVersionHostCount[];
  available: string[];
  /** The environment's latest rollout, null when it never had one. */
  rollout: EnvOsqueryRollout | null;
  /** Windows hosts in the environment; their upgrades cannot be rolled back automatically. */
  windows_hosts: number;
}

export interface OsqueryPin {
  version: string;
  request_id: string;
  expires_at: string | null;
  updated_by: string;
  updated_at: string;
}

/** Host-reported strings (version, reason) are untrusted: render as plain text. */
export interface OsqueryUpgrade {
  result: 'ok' | 'rejected' | 'skipped' | string;
  version: string;
  reason: string;
  request_id: string;
  reported_at: string;
}

/** Wire shape of NodeOsqueryResponse. */
export interface NodeOsquery {
  pin: OsqueryPin | null;
  target: { version: string; source: 'pin' | 'environment' | string } | null;
  installed_version: string;
  upgrade: OsqueryUpgrade | null;
  available: string[];
  /** True when the node's stored platform has no osquery package (e.g. freebsd). */
  platform_unsupported: boolean;
  /** Set only while the environment target is a running or paused rollout. */
  rollout: NodeOsqueryRollout | null;
}

/** Wire shape of NodeOsqueryRollout: where the host stands in the rollout. */
export interface NodeOsqueryRollout {
  state: 'running' | 'paused' | string;
  /** 1-based stage this host joins; stages[stage - 1] is its percent. */
  stage: number;
  stages: number[];
  /** When that stage opens; null when paused or already open. */
  eligible_at: string | null;
}

/** Wire shape of EnvOsqueryRolloutCounts. */
export interface EnvOsqueryRolloutCounts {
  eligible: number;
  upgraded: number;
  waiting: number;
  rolled_back: number;
}

/** Host and reason are host-reported and untrusted: render as plain text. */
export interface RolledBackHost {
  host: string;
  reason: string;
  at: string;
}

/** Wire shape of EnvOsqueryRollout. `stage` is 1-based; `stages` lists the percent of hosts per stage. */
export interface EnvOsqueryRollout {
  state: 'running' | 'paused' | 'completed' | 'aborted' | string;
  request_id: string;
  version: string;
  stage: number;
  stages: number[];
  stage_opened_at: string;
  next_stage_at: string | null;
  counts: EnvOsqueryRolloutCounts;
  paused: RolledBackHost | null;
  rolled_back_hosts: RolledBackHost[] | null;
}
