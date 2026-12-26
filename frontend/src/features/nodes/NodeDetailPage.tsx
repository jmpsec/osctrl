import { lazy, Suspense, useState, useRef, useEffect, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { usePageTitle } from '$/lib/usePageTitle';
import { useLocale } from '$/i18n/useLocale';
import { NodeAlertModal } from './NodeAlertModal';
import { useOsctrldEnabled } from '$/lib/useOsctrldEnabled';
import { OsctrldDownBanner } from './OsctrldDownBanner';
import { nodeAlertCoverage, coverageSummary } from './alertCoverage';
import { useParams, Link, useNavigate } from '@tanstack/react-router';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Archive, Bell, Copy, FileArchive, PlayCircle, RefreshCw, Tag, Terminal } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { getNode, getNodeConfig, getNodeFlags, listNodeLogs, deleteNode, getNodePosture, getNodePostureScore } from '$/api/nodes';
import { runCarve } from '$/api/carves';
import { runQuery } from '$/api/queries';
import { listSavedQueries } from '$/api/saved-queries';
import { listEnvTags, tagNode } from '$/api/tags';
import { listAlertRules } from '$/api/alerts';
import type { NodePosture, NodeUptime, PostureScore } from '$/api/types';
import { useMe } from '$/lib/useMe';
import { canReadNodeData, canSeePage, canWritePage, envCaps } from '$/lib/access';
import { listEnvironments } from '$/api/environments';
import {
  getNodeActivity,
  getNodeActivityTiles,
  type ActivityInterval,
  type NodeActivityBucket,
  type NodeTileSeries,
  type TileCategory,
  TILE_CATEGORIES,
  TILE_CATEGORY_LABELS,
  tileLastSeen,
  tileCategoryTotal,
} from '$/api/stats';
import { getFeatures } from '$/api/features';
import { AuthError } from '$/api/client';
import type { NodeLogEntry } from '$/api/types';
import { formatRelative, formatAbsolute, formatBucketAgo } from '$/lib/time';
import { countryFlag } from '$/lib/flags';
import { isNodeActive, useInactiveHours } from '$/lib/node-status';
import { cn } from '$/lib/cn';
import { buttonClasses } from '$/components/atoms/Button';
import { StatusPip } from '$/components/data/StatusPip';
import { StatusBadge } from '$/components/data/StatusBadge';
import { MetadataBadge } from '$/components/data/MetadataBadge';
import { Skeleton } from '$/components/data/Skeleton';
import { EmptyState } from '$/components/data/EmptyState';
import { SearchInput } from '$/components/data/SearchInput';
import { ModalShell } from '$/components/feedback/ModalShell';
import { HealthBadge, TagChips } from './nodeSignals';
import { NodeConfigTab } from './NodeConfigTab';
import { getNodeExtensions } from '$/api/extensions';
import { NodeFileExplorerTab } from './NodeFileExplorerTab';
import { ModeOverridesCard } from '$/features/santa/SettingsTab';
import { NodeVulnerabilitiesTab } from '$/features/vulnerabilities/NodeVulnerabilitiesTab';
import { NodeBaselinesTab } from '$/features/baselines/NodeBaselinesTab';
import { recomputePostureScore, controlKey } from './postureScore';
import { appPath } from '$/lib/base-path'

// Keeps ECharts out of the node page until the posture tab is opened.
const PostureRadar = lazy(() => import('./PostureRadar'));

// NodeHeatmapBucket is the merged per-node activity grid the heatmap renders.
// status/result/query come from the DB-backed logging buckets (full history,
// requested at hourly granularity); config comes from the Redis rollup series
// (hourly, aligned by timestamp). carve is intentionally absent — it is
// replaced by config, which is the rarer-of-the-two-but-now-tracked endpoint.
interface NodeHeatmapBucket {
  bucket_start: string;
  status: number;
  result: number;
  query: number;
  config: number;
  /**
   * ERROR-severity status logs. A subset of the status traffic rather than
   * additional events, so it is deliberately left out of the heatmap's total.
   */
  error: number;
}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------

type Tab = 'details' | 'status-logs' | 'result-logs' | 'posture' | 'vulnerabilities' | 'baselines' | 'file-explorer' | 'configuration';
type NodeActionModal = 'query' | 'carve' | 'tag' | 'alert' | null;
const TAG_TYPE_REGULAR = 6;

/** UTC calendar date (YYYY-MM-DD) of an ISO timestamp, matching formatAbsolute's UTC. */
const isoDate = (iso: string | null) => (iso ? iso.slice(0, 10) : '—');
const POSTURE_QUERY_PREFIX = 'osctrl:posture:';

// ---------------------------------------------------------------------------
// Detail field groups
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// KvGrid — compact 2-or-3-column key/value grid that replaces the legacy
// FieldGroup row-stack. Each item declares a label + value; `wide: true`
// spans the row so long UUIDs / hashes stay readable. The grid uses cell
// borders that clip to the rounded container (overflow-hidden) — same
// ruled-table treatment used in the brand guide spec tables.
// ---------------------------------------------------------------------------

type KvItem = {
  label: string;
  value: React.ReactNode;
  wide?: boolean;
};

function KvGrid({
  title,
  items,
  cols = 2,
}: {
  title: string;
  items: KvItem[];
  cols?: 2 | 3;
}) {
  return (
    <section className="mb-5">
      <h3 className="text-xs font-semibold uppercase tracking-[0.12em] text-[color:var(--text-3)] mb-2 px-1">
        {title}
      </h3>
      <div
        className={cn(
          'border border-[color:var(--border)] rounded-lg overflow-hidden',
          'bg-[color:var(--bg-1)]',
          cols === 3
            ? 'grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3'
            : 'grid grid-cols-1 sm:grid-cols-2',
        )}
      >
        {items.map(({ label, value, wide }) => (
          <div
            key={label}
            className={cn(
              'px-4 py-2 border-b border-r border-[color:var(--border)]',
              'last:border-b-0',
              wide && 'sm:col-span-2',
              wide && cols === 3 && 'lg:col-span-3',
            )}
          >
            <dt className="text-xs font-medium uppercase tracking-[0.1em] text-[color:var(--text-3)] mb-0.5">
              {label}
            </dt>
            <dd className="text-xs text-[color:var(--text-1)] break-all">{value}</dd>
          </div>
        ))}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// HeroStrip — 5 load-bearing signals above the tabs (status, platform,
// osquery version, last seen, data received). Always visible regardless of
// active tab so an operator can take in the node's "is it healthy / what is
// it / when did I last hear from it" facts in one glance.
// ---------------------------------------------------------------------------

function fmtBytes(n: number): string {
  if (n >= 1_000_000_000) return `${(n / 1_000_000_000).toFixed(1)} GB`;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)} MB`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(0)} KB`;
  return `${n} B`;
}

function formatNodeUptime(uptime?: NodeUptime): string {
  if (!uptime) return '—';
  const parts: string[] = [];
  if (uptime.days > 0) parts.push(`${uptime.days}d`);
  if (uptime.hours > 0 || parts.length > 0) parts.push(`${uptime.hours}h`);
  if (uptime.minutes > 0 || parts.length > 0) parts.push(`${uptime.minutes}m`);
  if (parts.length === 0) parts.push(`${uptime.seconds}s`);
  return parts.join(' ');
}

interface HeroStripProps {
  node: {
    platform: string;
    platform_version: string;
    osquery_version: string;
    last_seen: string;
    bytes_received: number;
  };
  isActive: boolean | undefined;
}

function HeroStrip({ node, isActive }: HeroStripProps) {
  const cells: { label: string; value: React.ReactNode }[] = [
    {
      label: 'Status',
      value: (
        <span className="inline-flex items-center gap-1.5">
          {isActive !== undefined && <StatusPip variant={isActive ? 'success' : 'dim'} live={isActive} />}
          <span
            className={cn(
              'text-xs font-medium',
              isActive ? 'text-[color:var(--success)]' : 'text-[color:var(--text-3)]',
            )}
          >
            {isActive === undefined ? 'Unknown' : isActive ? 'Active' : 'Inactive'}
          </span>
        </span>
      ),
    },
    {
      label: 'Platform',
      value: (
        <span>
          <span className="text-xs text-[color:var(--text-1)] font-medium capitalize">
            {node.platform}
          </span>
          {node.platform_version && (
            <span className="text-xs text-[color:var(--text-3)] ml-1 tabular-nums">
              {node.platform_version}
            </span>
          )}
        </span>
      ),
    },
    {
      label: 'osquery',
      value: (
        <span className="text-xs tabular-nums text-[color:var(--text-1)]">
          {node.osquery_version}
        </span>
      ),
    },
    {
      label: 'Last seen',
      value: (
        <span className="tnum text-xs">
          <span className="text-[color:var(--text-1)]" title={node.last_seen}>
            {formatRelative(node.last_seen)}
          </span>
          <br />
          <span className="text-xs text-[color:var(--text-3)] tabular-nums">
            {formatAbsolute(node.last_seen)}
          </span>
        </span>
      ),
    },
    {
      label: 'Data received',
      value: (
        <span className="text-xs tabular-nums text-[color:var(--text-1)]">
          {fmtBytes(node.bytes_received)}
        </span>
      ),
    },
  ];

  return (
    <div
      className={cn(
        'mb-5 grid border border-[color:var(--border)] rounded-lg overflow-hidden',
        'grid-cols-2 sm:grid-cols-3 lg:grid-cols-5',
        'bg-[color:var(--bg-1)]',
      )}
    >
      {cells.map(({ label, value }) => (
        <div
          key={label}
          className="px-4 py-3 border-r border-b border-[color:var(--border)] last:border-r-0"
        >
          <div className="text-xs font-semibold uppercase tracking-[0.1em] text-[color:var(--text-3)] mb-1">
            {label}
          </div>
          <div>{value}</div>
        </div>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Log viewer
// ---------------------------------------------------------------------------

function severityBadge(severity: unknown): { label: string; variant: 'info' | 'warning' | 'danger' } | null {
  if (severity == null) return null;
  const n = typeof severity === 'string' ? parseInt(severity, 10) : typeof severity === 'number' ? severity : null;
  if (n == null) return null;
  if (n <= 0) return { label: 'Info', variant: 'info' };
  if (n === 1) return { label: 'Warning', variant: 'warning' };
  if (n === 2) return { label: 'Error', variant: 'danger' };
  return { label: `Level ${n}`, variant: 'danger' };
}

function LogEntry({
  entry,
  type,
  onSearchColumn,
}: {
  entry: NodeLogEntry;
  type: 'status' | 'result';
  onSearchColumn?: (queryName: string, column: string, value: string) => void;
}) {
  const timestamp =
    (entry['created_at'] as string) ??
    (entry['calendarTime'] as string) ??
    (entry['unixTime'] != null ? new Date(Number(entry['unixTime']) * 1000).toISOString() : null);

  const isResult = type === 'result';

  // --- Result logs: try to parse columns as object or JSON string ---
  const columnsRaw = isResult ? entry['columns'] : undefined;
  let columns: Record<string, unknown> | null = null;
  if (columnsRaw && typeof columnsRaw === 'object' && !Array.isArray(columnsRaw)) {
    columns = columnsRaw as Record<string, unknown>;
  } else if (typeof columnsRaw === 'string') {
    try {
      const parsed = JSON.parse(columnsRaw);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        columns = parsed as Record<string, unknown>;
      }
    } catch { /* not JSON — fall through */ }
  }

  const queryName = typeof entry['name'] === 'string' ? (entry['name'] as string) : '';
  const action = typeof entry['action'] === 'string' ? (entry['action'] as string) : '';

  // --- Result with structured columns: compact inline key=value chips ---
  if (isResult && columns) {
    const entries = Object.entries(columns);
    return (
      <div className="border-b border-[color:var(--border)] py-1 px-3 group">
        <div className="flex items-center gap-2 text-xs mb-0.5">
          {queryName && <span className="text-[color:var(--signal)] font-medium truncate">{queryName}</span>}
          {action && <span className="text-[color:var(--text-3)]">{action}</span>}
          {timestamp && <span className="ml-auto text-[color:var(--text-3)] tnum" title={formatAbsolute(timestamp)}>{formatRelative(timestamp)}</span>}
        </div>
        <div className="flex flex-wrap gap-x-3 gap-y-0.5">
          {entries.map(([col, val]) => {
            const valueStr = val == null ? '' : typeof val === 'string' ? val : JSON.stringify(val);
            return (
              <div key={col} className="group/field inline-flex items-baseline gap-1 text-xs font-mono-tabular">
                <span className="text-[color:var(--text-3)]">{col}=</span>
                <span className="text-[color:var(--text-1)] break-all">
                  {valueStr || <span className="text-[color:var(--text-3)] italic">∅</span>}
                </span>
                {onSearchColumn && valueStr && (
                  <button type="button" aria-label={`Search ${col}`} title={`Search ${col} across env`} onClick={() => onSearchColumn(queryName, col, valueStr)} className={cn('inline-flex flex-shrink-0 px-0.5 rounded', 'text-[color:var(--text-3)] hover:text-[color:var(--signal)]', 'opacity-0 group-hover/field:opacity-100 transition-opacity', 'focus-visible:opacity-100')}>
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="w-3 h-3" aria-hidden><circle cx="11" cy="11" r="8" /><path d="M21 21l-4.35-4.35" /></svg>
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </div>
    );
  }

  // --- Status logs: structured layout with severity badge + metadata ---
  if (!isResult) {
    const sev = severityBadge(entry['severity']);
    const message = typeof entry['message'] === 'string' ? (entry['message'] as string) : '';
    const filename = typeof entry['filename'] === 'string' ? (entry['filename'] as string) : '';
    const line = entry['line'] != null ? String(entry['line']) : '';
    const version = typeof entry['version'] === 'string' ? (entry['version'] as string) : '';

    // Extract known fields and show the rest as a collapsible JSON block
    const knownKeys = new Set(['created_at', 'calendarTime', 'unixTime', 'message', 'filename', 'line', 'version', 'severity', 'environment', 'uuid', 'id', 'updated_at']);
    const extras = Object.entries(entry).filter(([k]) => !knownKeys.has(k));

    return (
      <div className="border-b border-[color:var(--border)] py-2 px-4 group">
        <div className="flex items-center gap-2 mb-1">
          {sev && (
            <StatusBadge variant={sev.variant} label={sev.label} />
          )}
          {timestamp && (
            <span className="text-xs text-[color:var(--text-3)] tabular-nums" title={formatAbsolute(timestamp)}>
              {formatRelative(timestamp)}
            </span>
          )}
          {filename && (
            <span className="font-mono-tabular text-xs text-[color:var(--text-3)] truncate" title={filename}>
              {filename}{line && `:${line}`}
            </span>
          )}
          {version && (
            <span className="ml-auto text-xs text-[color:var(--text-3)] tabular-nums">
              v{version}
            </span>
          )}
        </div>
        {message && (
          <p className="text-xs text-[color:var(--text-2)] leading-relaxed break-all">
            {message}
          </p>
        )}
        {extras.length > 0 && (
          <details className="mt-1.5">
            <summary className="text-xs text-[color:var(--text-3)] cursor-pointer hover:text-[color:var(--text-2)] select-none">
              {extras.length} more field{extras.length !== 1 ? 's' : ''}
            </summary>
            <pre className="mt-1 text-xs text-[color:var(--text-3)] font-mono-tabular whitespace-pre-wrap break-all leading-relaxed">
              {JSON.stringify(Object.fromEntries(extras), null, 2)}
            </pre>
          </details>
        )}
      </div>
    );
  }

  // --- Result logs without structured columns: show key fields + collapsible JSON ---
  const knownResultKeys = new Set(['created_at', 'calendarTime', 'unixTime', 'name', 'action', 'columns', 'epoch', 'counter', 'environment', 'uuid', 'id', 'updated_at']);
  const resultExtras = Object.entries(entry).filter(([k]) => !knownResultKeys.has(k));

  return (
    <div className="border-b border-[color:var(--border)] py-2 px-4 group">
      <div className="flex items-center gap-2 mb-1">
        {queryName && <span className="text-xs text-[color:var(--signal)] font-medium">{queryName}</span>}
        {action && <span className="text-xs text-[color:var(--text-2)]">{action}</span>}
        {timestamp && <span className="ml-auto text-xs text-[color:var(--text-3)] tabular-nums" title={formatAbsolute(timestamp)}>{formatRelative(timestamp)}</span>}
      </div>
      {typeof columnsRaw === 'string' && (
        <pre className="text-xs text-[color:var(--text-3)] font-mono-tabular whitespace-pre-wrap break-all leading-relaxed max-h-32 overflow-auto">
          {columnsRaw}
        </pre>
      )}
      {resultExtras.length > 0 && (
        <details className="mt-1.5">
          <summary className="text-xs text-[color:var(--text-3)] cursor-pointer hover:text-[color:var(--text-2)] select-none">
            {resultExtras.length} more field{resultExtras.length !== 1 ? 's' : ''}
          </summary>
          <pre className="mt-1 text-xs text-[color:var(--text-3)] font-mono-tabular whitespace-pre-wrap break-all leading-relaxed">
            {JSON.stringify(Object.fromEntries(resultExtras), null, 2)}
          </pre>
        </details>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// SQL builder for the "search across env" IR workflow.
// Maps a query name → likely osquery source table by suffix-matching against
// the starter sample set in $/api/samples. When we can't guess, we fall back
// to a placeholder SELECT the operator can edit before submit.
// ---------------------------------------------------------------------------

function buildSearchSQL(
  queryName: string,
  column: string,
  value: string,
): { sql: string; label: string } {
  const tableGuess = (() => {
    const n = queryName.toLowerCase();
    if (n.includes('processes')) return 'processes';
    if (n.includes('users')) return 'users';
    if (n.includes('listening_ports')) return 'listening_ports';
    if (n.includes('logged_in')) return 'logged_in_users';
    if (n.includes('cert')) return 'certificates';
    if (n.includes('crontab')) return 'crontab';
    if (n.includes('systemd')) return 'systemd_units';
    if (n.includes('launchd')) return 'launchd';
    if (n.includes('startup')) return 'startup_items';
    if (n.includes('scheduled_task')) return 'scheduled_tasks';
    if (n.includes('services_windows') || n.includes('service')) return 'services';
    if (n.includes('packages')) return 'deb_packages';
    if (n.includes('apps')) return 'apps';
    if (n.includes('programs')) return 'programs';
    if (n.includes('hosts')) return 'etc_hosts';
    if (n.includes('uptime')) return 'uptime';
    if (n.includes('kernel')) return 'kernel_info';
    if (n.includes('os_version') || n.includes('host_overview')) return 'os_version';
    return null;
  })();
  const escapedValue = value.replace(/'/g, "''");
  const truncated = value.slice(0, 24);
  if (tableGuess) {
    return {
      sql: `SELECT * FROM ${tableGuess} WHERE ${column} LIKE '%${escapedValue}%';`,
      label: `find ${column}~${truncated} (${tableGuess})`,
    };
  }
  return {
    sql:
      `-- adjust FROM clause; column "${column}" came from result "${queryName}"\n` +
      `SELECT * FROM <TABLE> WHERE ${column} LIKE '%${escapedValue}%';`,
    label: `find ${column}~${truncated}`,
  };
}

function LogsTab({
  env,
  uuid,
  type,
  onSearchColumn,
  filterEntry,
}: {
  env: string;
  uuid: string;
  type: 'status' | 'result';
  onSearchColumn?: (queryName: string, column: string, value: string) => void;
  filterEntry?: (entry: NodeLogEntry) => boolean;
}) {
  const accumulatedRef = useRef<NodeLogEntry[]>([]);
  const sinceRef = useRef<string | undefined>(undefined);

  // Live (already-debounced by SearchInput) free-text search. Empty string =
  // "no filter". When this changes we drop the accumulator and re-fetch from
  // scratch so the page reflects only matching rows.
  const [searchQ, setSearchQ] = useState('');

  // Severity filter for status logs only. '' = "all severities".
  const [severity, setSeverity] = useState('');

  // Reset accumulator + search when tab type changes
  useEffect(() => {
    accumulatedRef.current = [];
    sinceRef.current = undefined;
    setSearchQ('');
    setSeverity('');
  }, [type]);

  // Drop the running accumulator + since cursor whenever the (debounced)
  // search term or severity filter changes, so the next query starts fresh.
  useEffect(() => {
    accumulatedRef.current = [];
    sinceRef.current = undefined;
  }, [searchQ, severity]);

  const { data, isLoading, isError, error, isFetching } = useQuery({
    queryKey: ['node-logs', env, uuid, type, searchQ, severity],
    queryFn: async () => {
      const res = await listNodeLogs(
        env,
        uuid,
        type,
        100,
        sinceRef.current,
        searchQ || undefined,
        type === 'status' && severity ? severity : undefined,
      );
      if (res.items.length > 0) {
        // API returns newest-first (ORDER BY created_at DESC); items[0] is the most recent.
        const newest = res.items[0];
        const ts =
          (newest['created_at'] as string | undefined) ??
          (newest['calendarTime'] as string | undefined);
        if (ts) sinceRef.current = ts;
      }
      const nextItems = filterEntry ? res.items.filter(filterEntry) : res.items;
      if (nextItems.length > 0) {
        // Prepend new entries (newest-first) ahead of already-accumulated ones
        accumulatedRef.current = [...nextItems, ...accumulatedRef.current];
      }
      return { ...res, items: accumulatedRef.current };
    },
    staleTime: 10_000,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
  });

  const items = data?.items ?? [];

  return (
    <div className="flex flex-col h-full min-h-0">
      {/* Search header — debounced via SearchInput's internal 300ms timer */}
      <div className="flex items-center gap-2 px-4 py-2 border-b border-[color:var(--border)]">
        <SearchInput
          id={`node-logs-search-${type}`}
          value={searchQ}
          onChange={setSearchQ}
          placeholder={`Search ${type} logs…`}
          className="flex-1"
        />
        {type === 'status' && (
          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className={cn(
              'px-2 py-1.5 text-xs rounded-md border shrink-0',
              'bg-[color:var(--bg-3)] text-[color:var(--text-1)]',
              'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
              'border-[color:var(--border)]',
            )}
          >
            <option value="">All severities</option>
            <option value="0">Info</option>
            <option value="1">Warning</option>
            <option value="2">Error</option>
          </select>
        )}
      </div>

      {isLoading ? (
        <div className="p-4 space-y-2">
          {Array.from({ length: 5 }).map((_, i) => (
            <Skeleton key={i} className="h-12 w-full" />
          ))}
        </div>
      ) : isError ? (
        <EmptyState
          icon={
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <circle cx="12" cy="12" r="10" />
              <path d="M12 8v4M12 16h.01" />
            </svg>
          }
          title={error instanceof Error ? error.message : 'Failed to load logs'}
        />
      ) : items.length === 0 ? (
        <EmptyState
          icon={
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
              <path d="M9 12h6M9 16h6M9 8h6M5 3h14a2 2 0 012 2v14a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2z" />
            </svg>
          }
          title={searchQ || severity ? `No ${type} logs match the current filters.` : 'No log entries.'}
        />
      ) : (
        <div className="overflow-auto" data-stale={isFetching ? 'true' : undefined}>
          {items.map((entry, i) => (
            <LogEntry
              key={(entry['created_at'] as string | undefined) ?? `idx-${i}`}
              entry={entry}
              type={type}
              onSearchColumn={onSearchColumn}
            />
          ))}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// NodeDetailPage
// ---------------------------------------------------------------------------

const TABS = [
  { id: 'details' as Tab, label: 'Details' },
  { id: 'status-logs' as Tab, label: 'Status logs' },
  { id: 'result-logs' as Tab, label: 'Result logs' },
  { id: 'posture' as Tab, label: 'Posture' },
  { id: 'vulnerabilities' as Tab, label: 'Vulnerabilities' },
  { id: 'baselines' as Tab, label: 'Baselines' },
  { id: 'configuration' as Tab, label: 'Configuration' },
  { id: 'file-explorer' as Tab, label: 'File Explorer' },
] as const;

// Toolbar icons borrow the SideNav's tone chip — coloured glyph on a tinted
// square — and reuse the same tone per section (queries violet, carves rose,
// tags green, nodes sky) so an action reads as the thing it navigates to.
const actionTones = {
  violet: 'var(--nav-violet)',
  rose: 'var(--nav-rose)',
  sky: 'var(--info)',
  green: 'var(--success)',
  amber: 'var(--warning)',
  neutral: 'var(--text-2)',
  danger: 'var(--danger)',
} as const;

function ActionIcon({
  tone,
  icon: Icon,
}: {
  tone: keyof typeof actionTones;
  icon: LucideIcon;
}) {
  const color = actionTones[tone];
  return (
    <span
      className="flex h-5 w-5 flex-shrink-0 items-center justify-center rounded-[5px] border"
      style={{
        color,
        backgroundColor: `color-mix(in srgb, ${color} 11%, transparent)`,
        borderColor: `color-mix(in srgb, ${color} 24%, transparent)`,
      }}
      aria-hidden
    >
      <Icon size={14} strokeWidth={1.8} />
    </span>
  );
}

// Single definition of the node action-toolbar button look, so every button
// keeps the same height and never wraps mid-label into the hostname block.
const actionBtn = buttonClasses({
  variant: 'ghost',
  className: 'w-full xl:w-auto whitespace-nowrap',
});
const actionBtnDanger = buttonClasses({
  variant: 'danger',
  className: 'w-full xl:w-auto whitespace-nowrap',
});

export function NodeDetailPage() {
  const { t } = useTranslation();
  const { formatNumber } = useLocale();
  usePageTitle(t('pageTitle.node'));
  const { env, uuid } = useParams({ from: '/_app/env/$env/nodes/$uuid' as const });
  const navigate = useNavigate();
  const { data: inactivity } = useInactiveHours(env);
  const [activeTab, setActiveTab] = useState<Tab>('details');
  const [activityInterval, setActivityInterval] = useState<ActivityInterval>('6h');
  const [copiedNodeKey, setCopiedNodeKey] = useState(false);
  const [copyNodeKeyError, setCopyNodeKeyError] = useState<string | null>(null);
  const [actionModal, setActionModal] = useState<NodeActionModal>(null);
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const { data: features } = useQuery({
    queryKey: ['features'],
    queryFn: () => getFeatures(),
    staleTime: 5 * 60_000,
  });
  const { enabled: osctrldEnabled } = useOsctrldEnabled();
  const postureEnabled = features?.posture === true;
  const consoleEnabled = features?.console === true;
  const fileExplorerEnabled = features?.file_explorer === true;
  const vulnsEnabled = features?.vulnerabilities === true;
  const alertsEnabled = features?.alerts === true;
  const santaEnabled = features?.santa === true;
  // Decide whether to show destructive actions (Delete). The server
  // requires AdminLevel on the env for DELETE; we mirror that gate
  // in the UI so non-admins don't see a button that would 403.
  // Super-admins bypass; env-scoped admins get it on their env(s).
  const { data: me } = useMe();
  const { data: envs } = useQuery({
    queryKey: ['environments'],
    queryFn: () => listEnvironments(),
    staleTime: 60_000,
  });
  const envRow = envs?.find((e) => e.name === env);
  const envUuid = envRow?.uuid;
  const envID = envRow?.id;
  const caps = envCaps(me, envUuid ?? '');
  const canAdminNode = envUuid !== undefined && caps.manage;
  // Baseline status is node data: the drift route needs a query or carve tier.
  const baselinesVisible = features?.baselines === true && envUuid !== undefined && canReadNodeData(me, envUuid);
  // Admin-only on the server (every denial is audited), so don't fire it for
  // other viewers. Shares its key with NodeConfigTab so saving/removing an
  // override updates the banner and tab dot immediately. An expired override
  // keeps its text (expired: true), so "has an override" is simply a non-empty
  // override.
  const { data: nodeConfig } = useQuery({
    queryKey: ['node-config', env, uuid],
    queryFn: () => getNodeConfig(env, uuid),
    enabled: canAdminNode,
    staleTime: 10_000,
  });
  const { data: flagsData } = useQuery({
    queryKey: ['node-flags', env, uuid],
    queryFn: () => getNodeFlags(env, uuid),
    enabled: canAdminNode && osctrldEnabled,
    staleTime: 10_000,
  });
  // Same key as NodeExtensionsView. Only command-execution assignments on this
  // host drive the banner; the endpoint is admin-only like the other overrides.
  const { data: extensionsData } = useQuery({
    queryKey: ['node-extensions', env, uuid],
    queryFn: () => getNodeExtensions(env, uuid),
    enabled: canAdminNode && osctrldEnabled,
    staleTime: 10_000,
  });
  // Ignore anything cached from before osctrld was switched off.
  const nodeFlags = osctrldEnabled ? flagsData : undefined;
  const nodeExtensions = osctrldEnabled ? extensionsData : undefined;
  const hostExtensions = nodeExtensions?.assignments ?? [];
  // Command-execution extensions revoked (removed or expired) that osctrld
  // reported it could not remove from this host.
  const lingeringExtensions = (nodeExtensions?.status ?? []).filter((st) => st.lingering);
  const hasConfigOverride = nodeConfig !== undefined && nodeConfig.override !== '';
  const hasFlagsOverride = nodeFlags !== undefined && nodeFlags.override !== '';

  const visibleTabs = useMemo(
    () => TABS.filter((tab) => {
      if (tab.id === 'posture') return postureEnabled;
      if (tab.id === 'vulnerabilities') return vulnsEnabled;
      if (tab.id === 'baselines') return baselinesVisible;
      if (tab.id === 'file-explorer') return fileExplorerEnabled;
      if (tab.id === 'configuration') return canAdminNode;
      return true;
    }),
    [baselinesVisible, canAdminNode, fileExplorerEnabled, postureEnabled, vulnsEnabled],
  );

  useEffect(() => {
    if (activeTab === 'posture' && !postureEnabled) {
      setActiveTab('details');
    }
    if (activeTab === 'vulnerabilities' && !vulnsEnabled) {
      setActiveTab('details');
    }
    if (activeTab === 'baselines' && !baselinesVisible) {
      setActiveTab('details');
    }
    if (activeTab === 'file-explorer' && !fileExplorerEnabled) {
      setActiveTab('details');
    }
  }, [activeTab, baselinesVisible, fileExplorerEnabled, postureEnabled, vulnsEnabled]);

  function handleTabKeyDown(e: React.KeyboardEvent) {
    const currentIndex = visibleTabs.findIndex((t) => t.id === activeTab);
    let nextIndex = currentIndex;
    if (e.key === 'ArrowLeft') nextIndex = (currentIndex - 1 + visibleTabs.length) % visibleTabs.length;
    else if (e.key === 'ArrowRight') nextIndex = (currentIndex + 1) % visibleTabs.length;
    else return;
    e.preventDefault();
    const nextTab = visibleTabs[nextIndex];
    setActiveTab(nextTab.id);
    tabRefs.current[nextIndex]?.focus();
  }

  const { data: node, isLoading, isError, error } = useQuery({
    queryKey: ['node', env, uuid],
    queryFn: () => getNode(env, uuid),
    staleTime: 10_000,
  });

  const canQueryNode = envUuid !== undefined && caps.query;
  const canCarveNode = envUuid !== undefined && caps.carve;

  // Which alert rules would fire for this node. One unfiltered list is
  // enough for all three scopes (node / env / global) and is shared with
  // the Alerts page by the same query key prefix, so creating a rule from
  // the modal refreshes the marker. Listing rules is global-admin only —
  // gate on that, not canAdminNode, or an env-admin fires a doomed 403.
  const { data: alertRules } = useQuery({
    queryKey: ['alert-rules', 'all'],
    queryFn: () => listAlertRules(),
    enabled: alertsEnabled && canSeePage(me, 'alerts'),
    staleTime: 60_000,
  });
  const coveringRules = useMemo(
    () => (node ? nodeAlertCoverage(alertRules ?? [], envID, node.uuid) : []),
    [alertRules, envID, node],
  );

  // Archive the current node. The backend's POST /nodes/{env}/delete
  // handler maps to ArchiveDeleteByUUID — it always snapshots into the
  // archive table BEFORE removing the live row, so every removal goes
  // through the archive. We deliberately only expose this single op
  // (no separate hard-delete) so accidental clicks remain forensically
  // recoverable. Until an /archive page lands the recovery is "query
  // archive_osquery_nodes" — but the snapshot exists.
  const qc = useQueryClient();
  const [actionError, setActionError] = useState<string | null>(null);
  const archiveMut = useMutation({
    mutationFn: () => deleteNode(env, uuid),
    onSuccess: () => {
      setActionError(null);
      // Bust the listing caches so the Nodes table reflects removal
      // before we land back on it.
      void qc.invalidateQueries({ queryKey: ['nodes', env] });
      void qc.invalidateQueries({ queryKey: ['node', env, uuid] });
      void navigate({ to: '/_app/env/$env/nodes', params: { env } });
    },
    onError: (err) =>
      setActionError(err instanceof Error ? err.message : 'Action failed'),
  });

  function handleArchive() {
    if (!confirm(`Archive node ${node?.hostname ?? uuid}?\n\nThe node is snapshotted into the archive table and removed from the active list. A forensic record is retained.`)) {
      return;
    }
    archiveMut.mutate();
  }

  async function handleCopyNodeKey() {
    if (!node?.node_key) return;
    try {
      await navigator.clipboard.writeText(node.node_key);
      setCopiedNodeKey(true);
      setCopyNodeKeyError(null);
      setTimeout(() => setCopiedNodeKey(false), 1500);
    } catch {
      setCopyNodeKeyError('Clipboard blocked by browser');
    }
  }

  function handleRefresh() {
    void qc.invalidateQueries({ queryKey: ['node', env, uuid] });
  }

  // Node-scoped activity heatmap — now embedded in the default Details view.
  // Keep the polling scoped to the Details tab so switching into raw log views
  // does not leave a background refresh loop running for an off-screen chart.
  // DB-backed per-node activity, requested at an interval-scaled granularity
  // and merged with the hourly Redis config series below. status/result/query
  // keep their full history from the logging tables; carve is dropped in
  // favor of config (see mergeNodeActivityBuckets).
  // The fixed-resolution grid keeps the same density at every selected range.
  const activityBucketSeconds =
    (NODE_INTERVAL_HOURS[activityInterval] * 3600) / NODE_ACTIVITY_COLUMNS;
  const { data: activityBuckets = [], isLoading: activityLoading } = useQuery({
    queryKey: ['node-activity', env, uuid, activityInterval],
    queryFn: () => getNodeActivity(env, uuid, activityInterval, activityBucketSeconds),
    staleTime: 30_000,
    refetchInterval: 30_000,
    enabled: activeTab === 'details',
  });

  // Redis-backed per-endpoint series (config + read/write split). Hourly; the
  // window tracks the heatmap interval so config aligns with the DB buckets.
  const daysForInterval = Math.max(
    1,
    Math.ceil(NODE_INTERVAL_HOURS[activityInterval] / 24),
  );
  const { data: activityTiles, isLoading: tilesLoading } = useQuery({
    queryKey: ['node-activity-tiles', env, uuid, activityInterval],
    queryFn: () => getNodeActivityTiles(env, uuid, daysForInterval),
    staleTime: 30_000,
    refetchInterval: 30_000,
    enabled: activeTab === 'details',
  });

  // Fixed 24h readout for the per-endpoint last-seen panel (independent of the
  // heatmap's interval so it always reflects the last day).
  const { data: activityTiles24h, isLoading: tiles24hLoading } = useQuery({
    queryKey: ['node-activity-tiles-24h', env, uuid],
    queryFn: () => getNodeActivityTiles(env, uuid, 1),
    staleTime: 30_000,
    refetchInterval: 30_000,
    enabled: activeTab === 'details',
  });

  // Merge the hourly DB buckets (status/result/query, with history) with the
  // hourly Redis config series (aligned by timestamp) into the grid the
  // heatmap renders. Config hours outside the Redis window read as 0.
  const heatmapBuckets = useMemo(
    () => mergeNodeActivityBuckets(activityBuckets, activityTiles),
    [activityBuckets, activityTiles],
  );

  // IR workflow: clicking the 🔍 button on a result-log row hands an operator
  // a prefilled query-run form. SQL is best-effort from buildSearchSQL; when
  // the table can't be guessed the operator edits the placeholder.
  function onSearchColumn(queryName: string, column: string, value: string) {
    const { sql, label } = buildSearchSQL(queryName, column, value);
    void navigate({
      to: '/_app/env/$env/queries/new',
      params: { env },
      search: { sql, name: label },
    });
  }

  // Redirect to login on 401
  if (isError && error instanceof AuthError) {
    void navigate({ to: '/login' });
    return null;
  }

  const isActive = node ? isNodeActive(node.last_seen, inactivity?.inactive_hours) : undefined;

  return (
    <div className="flex flex-col h-full min-h-0 px-6 py-4 max-w-5xl mx-auto w-full">
      {/* ── Back link ── */}
      <div className="mb-4">
        <Link
          to="/_app/env/$env/nodes"
          params={{ env }}
          className={cn(
            'inline-flex items-center gap-1 text-sm text-[color:var(--text-3)]',
            'hover:text-[color:var(--text-1)] transition-colors',
            'focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)] rounded',
          )}
        >
          <svg className="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M15 18l-6-6 6-6" />
          </svg>
          Back to nodes
        </Link>
      </div>

      {/* ── Header ── */}
      <div className="mb-6 flex flex-col gap-3 xl:flex-row xl:items-start">
        {isLoading ? (
          <div className="flex-1 space-y-2">
            <Skeleton className="h-8 w-64" />
            <Skeleton className="h-4 w-48" />
          </div>
        ) : node ? (
          <>
            <div className="min-w-0 xl:flex-1">
              <h1
                className="font-display text-2xl font-bold text-[color:var(--text-1)] leading-tight break-words"
                title={node.hostname}
              >
                {node.hostname}
              </h1>
              <p className="font-mono-tabular text-xs text-[color:var(--text-3)] mt-0.5 break-all">
                {node.uuid}
              </p>
              {/* Alert coverage marker — present whenever a rule would fire
                  for this node, whether it names the node, covers its
                  environment, or is global. Links to Alerts, where the rule
                  itself can be edited. */}
              {coveringRules.length > 0 && (
                <Link
                  to="/_app/alerts"
                  className="mt-1.5 inline-block"
                  aria-label={`${coveringRules.length} alert ${
                    coveringRules.length === 1 ? 'rule' : 'rules'
                  } cover this node`}
                  title={coveringRules
                    .map(
                      ({ rule, scope }) =>
                        `${rule.name} — ${
                          scope === 'node'
                            ? 'this node'
                            : scope === 'environment'
                              ? `environment ${env}`
                              : 'global'
                        }`,
                    )
                    .join('\n')}
                >
                  <MetadataBadge className="gap-1.5 hover:border-[color:var(--border-strong)] hover:text-[color:var(--text-1)] transition-colors">
                    <Bell className="h-3 w-3 text-[color:var(--warning)]" aria-hidden="true" />
                    {coveringRules.length} alert {coveringRules.length === 1 ? 'rule' : 'rules'}
                    <span className="font-normal text-[color:var(--text-3)]">
                      {coverageSummary(coveringRules)}
                    </span>
                  </MetadataBadge>
                </Link>
              )}
            </div>
            {/* Single-node action toolbar — copy node_key, refresh, archive.
                Archive routes through the same DELETE endpoint with
                archive=true, which the server gates on env-admin —
                so the button hides for non-admins same as Delete. */}
            <div
              aria-label="Node actions"
              className="grid w-full grid-cols-2 gap-2 sm:grid-cols-3 xl:w-auto xl:max-w-[60%] xl:flex xl:flex-wrap xl:items-center xl:justify-end xl:flex-shrink-0"
            >
              {canQueryNode && (
                <button
                  type="button"
                  aria-label="Run query"
                  onClick={() => setActionModal('query')}
                  className={actionBtn}
                >
                  <ActionIcon tone="violet" icon={PlayCircle} />
                  Run Query
                </button>
              )}
              {canCarveNode && (
                <button
                  type="button"
                  aria-label="Carve file"
                  onClick={() => setActionModal('carve')}
                  className={actionBtn}
                >
                  <ActionIcon tone="rose" icon={FileArchive} />
                  Carve File
                </button>
              )}
              {/* Creating a rule needs alert-admin (or superuser). */}
              {alertsEnabled && canWritePage(me, 'alerts') && (
                <button
                  type="button"
                  aria-label="Create alert for this node"
                  title="Create an alert rule scoped to this node"
                  onClick={() => setActionModal('alert')}
                  className={actionBtn}
                >
                  <ActionIcon tone="amber" icon={Bell} />
                  Alert
                </button>
              )}
              {canAdminNode && (
                <button
                  type="button"
                  aria-label="Tag"
                  onClick={() => setActionModal('tag')}
                  className={actionBtn}
                >
                  <ActionIcon tone="green" icon={Tag} />
                  Tag
                </button>
              )}
              {consoleEnabled && canAdminNode && (
                <Link
                  to="/_app/env/$env/nodes/$uuid/console"
                  params={{ env, uuid }}
                  className={actionBtn}
                >
                  <ActionIcon tone="sky" icon={Terminal} />
                  Console
                </Link>
              )}
              {node.node_key && (
                <button
                  type="button"
                  aria-label="Copy node key"
                  onClick={handleCopyNodeKey}
                  className={actionBtn}
                >
                  <ActionIcon tone="neutral" icon={Copy} />
                  {copiedNodeKey ? 'Copied node key' : 'Copy node key'}
                </button>
              )}
              <button
                type="button"
                aria-label="Refresh node"
                onClick={handleRefresh}
                className={actionBtn}
              >
                <ActionIcon tone="neutral" icon={RefreshCw} />
                Refresh
              </button>
              {/* Single archive action — no separate hard-delete button.
                  Archive snapshots the node into archive_osquery_nodes
                  before removing the live row, so every removal is
                  forensically recoverable. The two-button shape that
                  used to live here looked like soft vs hard but mapped
                  to the same backend op, which read as misleading. If
                  a true hard-delete is ever needed it should land as a
                  separate package-level call gated behind a stronger
                  confirmation. */}
              {canAdminNode && (
                <button
                  type="button"
                  aria-label="Archive this node"
                  onClick={handleArchive}
                  disabled={archiveMut.isPending}
                  className={actionBtnDanger}
                >
                  <ActionIcon tone="danger" icon={Archive} />
                  {archiveMut.isPending ? 'Archiving…' : 'Archive'}
                </button>
              )}
            </div>
            {actionError && (
              <div
                role="alert"
                className="mt-2 w-full text-xs text-[color:var(--danger)]"
              >
                {actionError}
              </div>
            )}
            {copyNodeKeyError && (
              <div
                role="alert"
                className="mt-2 w-full text-xs text-[color:var(--danger)]"
              >
                {copyNodeKeyError}
              </div>
            )}
          </>
        ) : isError ? (
          <EmptyState
            icon={
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
                <circle cx="12" cy="12" r="10" />
                <path d="M12 8v4M12 16h.01" />
              </svg>
            }
            title={error instanceof Error ? error.message : 'Failed to load node'}
          />
        ) : null}
      </div>

      {/* ── Hero strip — load-bearing signals above the tabs ── */}
      {node && !isLoading && <HeroStrip node={node} isActive={isActive} />}
      {isLoading && (
        <div className="mb-5 grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 border border-[color:var(--border)] rounded-lg overflow-hidden">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="px-4 py-3 border-r border-[color:var(--border)]">
              <Skeleton className="h-3 w-12 mb-2" />
              <Skeleton className="h-4 w-20" />
            </div>
          ))}
        </div>
      )}

      {hasConfigOverride && nodeConfig && (
        <div
          role="status"
          className="mb-4 rounded-md border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 px-3 py-2 text-sm text-[color:var(--text-1)]"
        >
          This node has a configuration override, set by {nodeConfig.updated_by} on {isoDate(nodeConfig.updated_at)}.
          {nodeConfig.expires_at &&
            (nodeConfig.expired
              ? ` It expired on ${isoDate(nodeConfig.expires_at)} and is no longer applied.`
              : ` It expires ${isoDate(nodeConfig.expires_at)}.`)}
        </div>
      )}

      {hasFlagsOverride && nodeFlags && (
        <div
          role="status"
          className="mb-4 rounded-md border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 px-3 py-2 text-sm text-[color:var(--text-1)]"
        >
          This node has a flags override, set by {nodeFlags.updated_by} on {isoDate(nodeFlags.updated_at)}.
          {nodeFlags.expires_at &&
            (nodeFlags.expired
              ? ` It expired on ${isoDate(nodeFlags.expires_at)} and is no longer applied.`
              : ` It expires ${isoDate(nodeFlags.expires_at)}.`)}
        </div>
      )}

      <OsctrldDownBanner osctrld={nodeFlags?.osctrld} />

      {lingeringExtensions.map((st) => (
        // The error comes from the host: plain text only.
        <div
          key={`lingering:${st.name}`}
          role="alert"
          className="mb-4 rounded-md border border-[color:var(--danger)]/30 bg-[color:var(--danger)]/10 px-3 py-2 text-sm text-[color:var(--text-1)] break-all"
        >
          {`Command execution via ${st.name} was removed, but osctrld could not remove it from this host` +
            (st.error ? `: ${st.error}` : '.')}
        </div>
      ))}

      {hostExtensions.filter((a) => !lingeringExtensions.some((st) => st.name === a.name)).map((a) => {
        // The lingering warning above takes precedence. Only an `ok` status without a note (e.g. extensions disabled by
        // flags) proves the extension is running.
        const running =
          nodeExtensions?.status?.some((st) => st.name === a.name && st.result === 'ok' && !st.error) === true;
        return (
          <div
            key={a.extension_id}
            role="status"
            className="mb-4 rounded-md border border-[color:var(--warning)]/30 bg-[color:var(--warning)]/10 px-3 py-2 text-sm text-[color:var(--text-1)]"
          >
            {a.expired && a.expires_at
              ? `Command execution via ${a.name} expired on ${isoDate(a.expires_at)} and is no longer applied.`
              : running
                ? `Command execution is allowed on this host via ${a.name}, set by ${a.created_by} on ${isoDate(a.created_at)}.` +
                  (a.expires_at ? ` It expires ${isoDate(a.expires_at)}.` : '')
                : `Command execution was assigned to this host via ${a.name} but is not running.`}
          </div>
        );
      })}

      {/* ── Tabs ── */}
      <div className="border-b border-[color:var(--border)] mb-4">
        <nav
          role="tablist"
          aria-label="Node sections"
          className="flex gap-1 -mb-px"
          onKeyDown={handleTabKeyDown}
        >
          {visibleTabs.map(({ id, label }, idx) => (
            <button
              key={id}
              ref={(el) => { tabRefs.current[idx] = el; }}
              type="button"
              role="tab"
              id={`tab-${id}`}
              aria-selected={activeTab === id}
              aria-controls={`panel-${id}`}
              tabIndex={activeTab === id ? 0 : -1}
              onClick={() => setActiveTab(id)}
              className={cn(
                'px-4 py-2 text-sm font-medium border-b-2 transition-colors',
                'focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[color:var(--signal)]',
                'rounded-t',
                activeTab === id
                  ? 'border-[color:var(--signal)] text-[color:var(--text-1)]'
                  : 'border-transparent text-[color:var(--text-2)] hover:text-[color:var(--text-1)] hover:border-[color:var(--border)]',
              )}
            >
              {label}
              {id === 'configuration' && (hasConfigOverride || hasFlagsOverride || hostExtensions.length > 0 || lingeringExtensions.length > 0) && (
                <span
                  data-testid="config-override-dot"
                  aria-label="has override"
                  className="ml-1.5 inline-block h-1.5 w-1.5 rounded-full bg-[color:var(--warning)] align-middle"
                />
              )}
            </button>
          ))}
        </nav>
      </div>

      {/* ── Tab panels ── */}
      <div
        role="tabpanel"
        id={`panel-${activeTab}`}
        aria-labelledby={`tab-${activeTab}`}
        className={cn(
          'flex-1 min-h-0',
          activeTab === 'file-explorer' ? 'overflow-visible' : 'overflow-auto',
        )}
      >
        {activeTab === 'details' && node && (() => {
          // Pull the parsed system_info enrichment that the API now exposes
          // (pkg/types/node_view.go). When the node has no raw_enrollment or
          // the parse failed, every sub-field is undefined and the Hardware
          // section is omitted entirely below.
          const sys = node.system_info?.system;
          const bios = node.system_info?.bios;

          // Memory comes back from the DB as a string of raw bytes — turn
          // it into "30.8 GiB" for the operator. Falls back to the raw
          // string when parsing fails so we never hide bad data silently.
          const memoryDisplay = (() => {
            const n = Number(node.memory);
            if (!n || Number.isNaN(n)) return node.memory || '—';
            const gib = n / 1024 ** 3;
            return `${gib.toFixed(1)} GiB`;
          })();

          const hardwareItems: KvItem[] = [
            { label: 'Vendor', value: sys?.hardware_vendor ?? '—' },
            { label: 'Model', value: sys?.hardware_model ?? '—' },
            { label: 'CPU type', value: sys?.cpu_type ?? '—' },
            {
              label: 'Physical cores',
              value: (
                <span className="tabular-nums">
                  {sys?.cpu_physical_cores ?? '—'}
                </span>
              ),
            },
            {
              label: 'Logical cores',
              value: (
                <span className="tabular-nums">
                  {sys?.cpu_logical_cores ?? '—'}
                </span>
              ),
            },
            { label: 'BIOS vendor', value: bios?.vendor ?? '—' },
            { label: 'BIOS version', value: bios?.version ?? '—' },
            { label: 'BIOS date', value: bios?.date ?? '—' },
          ].filter((row) => row.value !== '—');

          return (
            <>
              <div className="mb-5">
                <NodeActivityHeatmap
                  interval={activityInterval}
                  buckets={heatmapBuckets}
                  onIntervalChange={setActivityInterval}
                  isLoading={activityLoading || tilesLoading}
                />
              </div>

              <div className="mb-5">
                <NodeEndpointLastSeen
                  series={activityTiles24h}
                  isLoading={tiles24hLoading}
                />
              </div>

              <KvGrid
                title="Health"
                items={[
                  {
                    label: 'Status',
                    value: <HealthBadge health={node.health} />,
                  },
                  {
                    label: 'Reason',
                    value: node.health?.reason || '—',
                  },
                  {
                    label: 'Signals',
                    value: node.health?.signals?.length ? (
                      <div className="flex flex-wrap gap-1">
                        {node.health.signals.map((signal) => (
                          <MetadataBadge key={signal}>{signal}</MetadataBadge>
                        ))}
                      </div>
                    ) : '—',
                  },
                  {
                    label: 'Tags',
                    value: <TagChips tags={node.tags} max={50} />,
                  },
                ]}
              />

              <KvGrid
                title="Identity"
                items={[
                  { label: 'Hostname', value: node.hostname },
                  { label: 'Local name', value: node.localname || '—' },
                  {
                    label: 'IP address',
                    value: (
                      <span className="text-xs flex items-center gap-1.5">
                        {node.country_code && (
                          <span className="text-sm" title={node.country_code}>
                            {countryFlag(node.country_code)}
                          </span>
                        )}
                        {node.ip_address}
                      </span>
                    ),
                  },
                  { label: 'Username', value: node.username || '—' },
                  { label: 'Environment', value: node.environment },
                  { label: 'osquery user', value: node.osquery_user || '—' },
                  {
                    label: 'UUID',
                    value: (
                      <span className="font-mono-tabular text-[color:var(--signal)] text-xs break-all">
                        {node.uuid}
                      </span>
                    ),
                    wide: true,
                  },
                ]}
              />

              <KvGrid
                title="System"
                items={[
                  { label: 'CPU', value: <span className="text-xs">{node.cpu || '—'}</span> },
                  {
                    label: 'Memory',
                    value: (
                      <span className="tabular-nums text-xs">{memoryDisplay}</span>
                    ),
                  },
                  { label: 'Platform', value: node.platform },
                  {
                    label: 'Platform version',
                    value: (
                      <span className="text-xs tabular-nums">
                        {node.platform_version || '—'}
                      </span>
                    ),
                  },
                  {
                    label: 'osquery version',
                    value: (
                      <span className="text-xs tabular-nums">{node.osquery_version}</span>
                    ),
                  },
                  {
                    label: 'Hardware serial',
                    value: (
                      <span className="font-mono-tabular text-xs text-[color:var(--text-2)]">
                        {node.hardware_serial || '—'}
                      </span>
                    ),
                  },
                  {
                    label: 'Config hash',
                    value: (
                      <span className="font-mono-tabular text-xs text-[color:var(--text-3)] break-all">
                        {node.config_hash || '—'}
                      </span>
                    ),
                    wide: true,
                  },
                  {
                    label: 'Daemon hash',
                    value: (
                      <span className="font-mono-tabular text-xs text-[color:var(--text-3)] break-all">
                        {node.daemon_hash || '—'}
                      </span>
                    ),
                    wide: true,
                  },
                ]}
              />

              {/* Hardware — only rendered when raw_enrollment had a parseable
                  system_info block. Three-column grid since the items are
                  short labels. */}
              {hardwareItems.length > 0 && (
                <KvGrid title="Hardware" items={hardwareItems} cols={3} />
              )}

              <KvGrid
                title="Lifecycle"
                items={[
                  ...(postureEnabled ? [
                    {
                      label: 'Uptime',
                      value: (
                        <span
                          className="tabular-nums text-xs"
                          title={node.uptime?.last_seen ? `Collected ${formatAbsolute(node.uptime.last_seen)}` : undefined}
                        >
                          {formatNodeUptime(node.uptime)}
                        </span>
                      ),
                    },
                  ] : []),
                  {
                    label: 'First seen',
                    value: (
                      <span className="tabular-nums text-xs">
                        {formatAbsolute(node.created_at)}
                      </span>
                    ),
                  },
                  {
                    label: 'Data received',
                    value: (
                      <span className="tabular-nums text-xs">
                        {t('nodes.bytes', { count: formatNumber(node.bytes_received) })}
                      </span>
                    ),
                  },
                ]}
              />
              {/* Santa runs on macOS only; overrides need environment admin, as on the server. */}
              {santaEnabled && canAdminNode && node.platform === 'darwin' && (
                <div className="mt-5">
                  <ModeOverridesCard env={env} node={uuid} />
                </div>
              )}
            </>
          );
        })()}

        {activeTab === 'details' && isLoading && (
          <div className="space-y-3">
            {Array.from({ length: 6 }).map((_, i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        )}

        {activeTab === 'posture' && postureEnabled && (
          <PostureTab env={env} uuid={uuid} />
        )}
        {activeTab === 'vulnerabilities' && vulnsEnabled && (
          <NodeVulnerabilitiesTab env={env} uuid={uuid} />
        )}
        {activeTab === 'baselines' && baselinesVisible && (
          <NodeBaselinesTab env={env} uuid={uuid} />
        )}
        {activeTab === 'configuration' && canAdminNode && node && (
          <NodeConfigTab env={env} uuid={uuid} hostname={node.hostname} platform={node.platform} />
        )}
        {activeTab === 'file-explorer' && fileExplorerEnabled && (
          <NodeFileExplorerTab env={env} uuid={uuid} />
        )}
        {activeTab === 'status-logs' && (
          <LogsTab env={env} uuid={uuid} type="status" />
        )}

        {activeTab === 'result-logs' && (
          <LogsTab
            env={env}
            uuid={uuid}
            type="result"
            onSearchColumn={onSearchColumn}
            filterEntry={(entry) =>
              !(typeof entry['name'] === 'string' && entry['name'].startsWith(POSTURE_QUERY_PREFIX))
            }
          />
        )}
      </div>

      {node && actionModal === 'query' && (
        <RunNodeQueryModal
          env={env}
          uuid={node.uuid}
          hostname={node.hostname}
          onClose={() => setActionModal(null)}
          onStarted={(name) => {
            setActionModal(null);
            void navigate({ to: '/_app/env/$env/queries/$name', params: { env, name } });
          }}
        />
      )}

      {node && actionModal === 'carve' && (
        <CarveNodeFileModal
          env={env}
          uuid={node.uuid}
          hostname={node.hostname}
          onClose={() => setActionModal(null)}
          onStarted={(name) => {
            setActionModal(null);
            void navigate({ to: '/_app/env/$env/carves/$name', params: { env, name } });
          }}
        />
      )}

      {node && actionModal === 'tag' && (
        <TagNodeModal
          env={env}
          uuid={node.uuid}
          hostname={node.hostname}
          onClose={() => setActionModal(null)}
          onTagged={() => {
            setActionModal(null);
            void qc.invalidateQueries({ queryKey: ['node', env, uuid] });
            void qc.invalidateQueries({ queryKey: ['nodes', env] });
          }}
        />
      )}

      {node && actionModal === 'alert' && (
        <NodeAlertModal
          envID={envID}
          envUuid={envUuid}
          envName={env}
          uuid={node.uuid}
          hostname={node.hostname}
          onClose={() => setActionModal(null)}
        />
      )}
    </div>
  );
}

function RunNodeQueryModal({
  env,
  uuid,
  hostname,
  onClose,
  onStarted,
}: {
  env: string;
  uuid: string;
  hostname: string;
  onClose: () => void;
  onStarted: (name: string) => void;
}) {
  const [chosen, setChosen] = useState('');
  const [sql, setSql] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const { data, isLoading } = useQuery({
    queryKey: ['saved-queries', env, 'node-action'],
    queryFn: () => listSavedQueries({ env, sort: 'name', dir: 'asc', pageSize: 200 }),
    staleTime: 60_000,
  });
  const list = data?.items ?? [];
  const mutation = useMutation({
    mutationFn: async () => {
      const trimmed = sql.trim();
      if (!trimmed) throw new Error('Query is required.');
      return runQuery(env, { query: trimmed, uuid_list: [uuid], exp_hours: 24 });
    },
    onSuccess: (res) => onStarted(res.query_name),
    onError: (e) => {
      if (e instanceof AuthError) {
        window.location.href = appPath('/login');
        return;
      }
      setErr(e instanceof Error ? e.message : 'Query failed');
    },
  });

  return (
    <ModalShell title={`Run query on ${hostname}`} titleId="node-run-query-modal-title" onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          mutation.mutate();
        }}
        className="space-y-4"
      >
        <div>
          <label htmlFor="node-query-select" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            Saved query
          </label>
          <select
            id="node-query-select"
            value={chosen}
            onChange={(e) => {
              const name = e.target.value;
              setChosen(name);
              const next = list.find((query) => query.name === name);
              if (next) setSql(next.query);
            }}
            disabled={isLoading || list.length === 0}
            className={cn(
              'w-full px-3 py-2 text-sm rounded-md border border-[color:var(--border)]',
              'bg-[color:var(--bg-3)] text-[color:var(--text-1)]',
              'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
              'disabled:opacity-50 disabled:cursor-not-allowed',
            )}
          >
            <option value="">
              {isLoading ? 'Loading saved queries…' : list.length === 0 ? 'No saved queries in this environment' : 'Pick a saved query…'}
            </option>
            {list.map((query) => (
              <option key={query.id} value={query.name}>
                {query.name}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor="node-query-sql" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            SQL query
          </label>
          <textarea
            id="node-query-sql"
            value={sql}
            onChange={(e) => {
              setSql(e.target.value);
              setChosen('');
            }}
            rows={5}
            placeholder="select * from os_version;"
            className={cn(
              'w-full px-3 py-2 text-sm rounded-md border border-[color:var(--border)]',
              'bg-[color:var(--bg-3)] text-[color:var(--text-1)] font-mono-tabular',
              'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
            )}
          />
        </div>

        {err && <p role="alert" className="text-xs text-[color:var(--danger)]">{err}</p>}

        <div className="flex items-center justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="px-3 py-1.5 text-xs font-medium rounded text-[color:var(--text-2)] hover:text-[color:var(--text-1)] hover:bg-[color:var(--bg-3)] transition-colors">
            Cancel
          </button>
          <button
            type="submit"
            disabled={mutation.isPending || sql.trim().length === 0}
            className="px-3 py-1.5 text-xs font-medium rounded bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)] transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {mutation.isPending ? 'Running…' : 'Run on node'}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

function CarveNodeFileModal({
  env,
  uuid,
  hostname,
  onClose,
  onStarted,
}: {
  env: string;
  uuid: string;
  hostname: string;
  onClose: () => void;
  onStarted: (name: string) => void;
}) {
  const [path, setPath] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const mutation = useMutation({
    mutationFn: async () => {
      const trimmed = path.trim();
      if (!trimmed) throw new Error('File path is required.');
      return runCarve(env, { path: trimmed, uuid_list: [uuid] });
    },
    onSuccess: (res) => onStarted(res.query_name),
    onError: (e) => {
      if (e instanceof AuthError) {
        window.location.href = appPath('/login');
        return;
      }
      setErr(e instanceof Error ? e.message : 'Carve failed');
    },
  });

  return (
    <ModalShell title={`Carve file from ${hostname}`} titleId="node-carve-file-modal-title" onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          mutation.mutate();
        }}
        className="space-y-4"
      >
        <div>
          <label htmlFor="node-carve-path" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            File path
          </label>
          <input
            id="node-carve-path"
            type="text"
            value={path}
            onChange={(e) => setPath(e.target.value)}
            placeholder="/etc/hosts"
            className={cn(
              'w-full px-3 py-2 text-sm rounded-md border border-[color:var(--border)]',
              'bg-[color:var(--bg-3)] text-[color:var(--text-1)] font-mono-tabular',
              'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
            )}
          />
        </div>

        {err && <p role="alert" className="text-xs text-[color:var(--danger)]">{err}</p>}

        <div className="flex items-center justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="px-3 py-1.5 text-xs font-medium rounded text-[color:var(--text-2)] hover:text-[color:var(--text-1)] hover:bg-[color:var(--bg-3)] transition-colors">
            Cancel
          </button>
          <button
            type="submit"
            disabled={mutation.isPending}
            className="px-3 py-1.5 text-xs font-medium rounded bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)] transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {mutation.isPending ? 'Starting…' : 'Start carve'}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

function TagNodeModal({
  env,
  uuid,
  hostname,
  onClose,
  onTagged,
}: {
  env: string;
  uuid: string;
  hostname: string;
  onClose: () => void;
  onTagged: () => void;
}) {
  const [chosen, setChosen] = useState('');
  const [customTag, setCustomTag] = useState('');
  const [err, setErr] = useState<string | null>(null);
  const { data: tags, isLoading } = useQuery({
    queryKey: ['tags', env],
    queryFn: () => listEnvTags(env),
    staleTime: 60_000,
  });
  const list = tags ?? [];
  const mutation = useMutation({
    mutationFn: async () => {
      const tag = (customTag.trim() || chosen).trim();
      if (!tag) throw new Error('Pick a tag to assign.');
      return tagNode(env, { uuid, tag, type: TAG_TYPE_REGULAR });
    },
    onSuccess: () => onTagged(),
    onError: (e) => {
      if (e instanceof AuthError) {
        window.location.href = appPath('/login');
        return;
      }
      setErr(e instanceof Error ? e.message : 'Tagging failed');
    },
  });

  return (
    <ModalShell title={`Tag ${hostname}`} titleId="node-tag-modal-title" onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          mutation.mutate();
        }}
        className="space-y-4"
      >
        <div>
          <label htmlFor="node-tag-select" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            Tag
          </label>
          <select
            id="node-tag-select"
            value={chosen}
            onChange={(e) => {
              setChosen(e.target.value);
              setCustomTag('');
            }}
            disabled={isLoading || list.length === 0}
            className={cn(
              'w-full px-3 py-2 text-sm rounded-md border border-[color:var(--border)]',
              'bg-[color:var(--bg-3)] text-[color:var(--text-1)]',
              'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
              'disabled:opacity-50 disabled:cursor-not-allowed',
            )}
          >
            <option value="">
              {isLoading ? 'Loading tags…' : list.length === 0 ? 'No tags in this environment' : 'Pick a tag…'}
            </option>
            {list.map((tag) => (
              <option key={tag.id} value={tag.name}>
                {tag.name}
                {tag.description ? ` — ${tag.description}` : ''}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor="node-custom-tag" className="block text-xs font-semibold text-[color:var(--text-2)] mb-1">
            Custom tag
          </label>
          <input
            id="node-custom-tag"
            type="text"
            value={customTag}
            onChange={(e) => {
              setCustomTag(e.target.value);
              if (e.target.value.trim()) setChosen('');
            }}
            placeholder="incident-response"
            className={cn(
              'w-full px-3 py-2 text-sm rounded-md border border-[color:var(--border)]',
              'bg-[color:var(--bg-3)] text-[color:var(--text-1)]',
              'focus:outline focus:outline-2 focus:outline-[color:var(--signal)]',
            )}
          />
        </div>

        {err && <p role="alert" className="text-xs text-[color:var(--danger)]">{err}</p>}

        <div className="flex items-center justify-end gap-2 pt-2">
          <button type="button" onClick={onClose} className="px-3 py-1.5 text-xs font-medium rounded text-[color:var(--text-2)] hover:text-[color:var(--text-1)] hover:bg-[color:var(--bg-3)] transition-colors">
            Cancel
          </button>
          <button
            type="submit"
            disabled={mutation.isPending || (!chosen && customTag.trim().length === 0)}
            className="px-3 py-1.5 text-xs font-medium rounded bg-[color:var(--signal)] text-[color:var(--accent-contrast)] hover:bg-[color:var(--signal-bright)] transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {mutation.isPending ? 'Tagging…' : 'Apply tag'}
          </button>
        </div>
      </form>
    </ModalShell>
  );
}

// ---------------------------------------------------------------------------
// NodeActivityHeatmap — 4-row strip showing what THIS node has been doing.
//
// Rows: status / result / query / config. Intensity uses per-row quantile
// breaks over the non-zero values so a single outlier bucket can't wash out
// the smaller bumps. Hover surfaces the per-bucket counts via the title attr.
// Same visual contract the env-scoped heatmap used to follow on the Nodes
// table page, but pivoted to per-node categories.
// ---------------------------------------------------------------------------

const NODE_ACTIVITY_CATEGORIES = [
  { key: 'status', label: 'status', cssVar: '--info' },
  { key: 'result', label: 'result', cssVar: '--signal' },
  { key: 'query', label: 'query', cssVar: '--success' },
  { key: 'config', label: 'config', cssVar: '--warning' },
  // Last, and the only row that is not ordinary traffic: these are the status
  // logs osquery flagged ERROR.
  { key: 'error', label: 'errors', cssVar: '--error-bright' },
] as const;

type NodeActivityCategoryKey = (typeof NODE_ACTIVITY_CATEGORIES)[number]['key'];

const NODE_INTERVAL_LABEL: Record<ActivityInterval, string> = {
  '3h': 'last 3h',
  '6h': 'last 6h',
  '12h': 'last 12h',
  '1d': 'last 24h',
  '2d': 'last 2d',
  '3d': 'last 3d',
  '7d': 'last 7d',
};

// Window length (in hours) for each interval. The Redis activity rollups are
// hourly with DefaultRetentionDays of history, so the per-node heatmap window
// is expressed in hours and capped by the retention on the backend.
const NODE_INTERVAL_HOURS: Record<ActivityInterval, number> = {
  '3h': 3,
  '6h': 6,
  '12h': 12,
  '1d': 24,
  '2d': 48,
  '3d': 72,
  '7d': 168,
};

// Intervals offered in the node activity picker. The heatmap renders a fixed
// column count, so every entry must divide evenly into buckets whose size
// is a backend-supported bucket_seconds value (see activityAllowedBucketSeconds).
// 3h is omitted because 3h / 48 would require 225-second buckets, below the
// backend's five-minute minimum.
const NODE_INTERVALS: ActivityInterval[] = ['6h', '12h', '1d', '2d', '3d', '7d'];

// Fixed column count for the node activity heatmap. Every interval renders
// this many cells; the per-cell time window (bucket size) scales with the
// selected interval so the grid always fills the same horizontal space.
const NODE_ACTIVITY_COLUMNS = 48;

function nodeFormatHHMM(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  const h = String(d.getHours()).padStart(2, '0');
  const m = String(d.getMinutes()).padStart(2, '0');
  return `${h}:${m}`;
}

// mergeNodeActivityBuckets aligns the hourly Redis config, query read/write,
// and status-error series onto the DB-backed activity grid
// (status/result/query). The DB grid uses a window-scaled bucket so the
// heatmap keeps a fixed column count; the Redis
// hourly series are folded into each cell by summing every hour that overlaps
// the cell:
//   - sub-hourly cells (6h/12h) → one hour overlaps, so the hour's count is
//     held across the cell (config fetches are continuous, so showing the
//     hour's activity in each of its sub-cells reads as "active this hour");
//   - hourly+ cells (1d and up) → counts are summed, which is honest coarsening.
// Hours outside the Redis window read as 0 — config history only exists going
// forward from when osctrl-tls started emitting activity events.
export function mergeNodeActivityBuckets(
  buckets: NodeActivityBucket[],
  tiles?: NodeTileSeries,
): NodeHeatmapBucket[] {
  const startMs = tiles ? Date.parse(tiles.start) : NaN;
  const hourMs = (tiles?.bucket_seconds ?? 3600) * 1000;
  const config = tiles?.config;
  const queryRead = tiles?.query_read;
  const queryWrite = tiles?.query_write;
  const statusError = tiles?.status_error;
  const cellMs =
    buckets.length >= 2
      ? Date.parse(buckets[1].bucket_start) - Date.parse(buckets[0].bucket_start)
      : 3600_000;
  // Length is taken from whichever series is present rather than from config
  // specifically, so a series that ships status_error without config (or vice
  // versa) still aligns instead of silently reading zero.
  const seriesLength = Math.max(
    config?.length ?? 0,
    queryRead?.length ?? 0,
    queryWrite?.length ?? 0,
    statusError?.length ?? 0,
  );
  return buckets.map((b) => {
    let configCount = 0;
    let queryCount = b.query;
    let errorCount = 0;
    if (seriesLength > 0 && !Number.isNaN(startMs)) {
      const cellStart = Date.parse(b.bucket_start);
      const cellEnd = cellStart + cellMs;
      let h = Math.floor((cellStart - startMs) / hourMs);
      while (h < seriesLength && startMs + h * hourMs < cellEnd) {
        if (h >= 0) {
          configCount += config?.[h] ?? 0;
          queryCount += (queryRead?.[h] ?? 0) + (queryWrite?.[h] ?? 0);
          errorCount += statusError?.[h] ?? 0;
        }
        h += 1;
      }
    }
    return {
      bucket_start: b.bucket_start,
      status: b.status,
      result: b.result,
      query: queryCount,
      config: configCount,
      error: errorCount,
    };
  });
}

function nodeMakeIntensityScale(
  buckets: NodeHeatmapBucket[],
  key: NodeActivityCategoryKey,
): (count: number) => number {
  const nonZero = buckets.map((b) => b[key]).filter((v) => v > 0).sort((a, b) => a - b);
  if (nonZero.length === 0) return () => 0;
  const q = (p: number) =>
    nonZero[Math.min(nonZero.length - 1, Math.floor(p * (nonZero.length - 1)))];
  const t1 = q(0.25);
  const t2 = q(0.5);
  const t3 = q(0.75);
  return (count: number) => {
    if (count <= 0) return 0;
    if (count <= t1) return 1;
    if (count <= t2) return 2;
    if (count <= t3) return 3;
    return 4;
  };
}

const NODE_STEP_ALPHA = [0, 0.2, 0.4, 0.7, 1] as const;

function nodeCellBackground(cssVar: string, step: number): string {
  if (step === 0) return 'color-mix(in oklab, var(--bg-3) 40%, transparent)';
  const pct = Math.round(NODE_STEP_ALPHA[step] * 100);
  return `color-mix(in oklab, var(${cssVar}) ${pct}%, transparent)`;
}

interface NodeActivityHeatmapProps {
  interval: ActivityInterval;
  buckets: NodeHeatmapBucket[];
  onIntervalChange: (i: ActivityInterval) => void;
  isLoading: boolean;
}

function NodeActivityHeatmap({
  interval,
  buckets,
  onIntervalChange,
  isLoading,
}: NodeActivityHeatmapProps) {
  const { t } = useTranslation();
  const n = buckets.length;
  const bucketSeconds =
    n >= 2
      ? Math.round(
          (Date.parse(buckets[1].bucket_start) - Date.parse(buckets[0].bucket_start)) /
            1000,
        )
      : 3600;

  const scales: Record<NodeActivityCategoryKey, (c: number) => number> = {
    status: nodeMakeIntensityScale(buckets, 'status'),
    result: nodeMakeIntensityScale(buckets, 'result'),
    query: nodeMakeIntensityScale(buckets, 'query'),
    config: nodeMakeIntensityScale(buckets, 'config'),
    error: nodeMakeIntensityScale(buckets, 'error'),
  };

  // Errors are excluded on purpose: they are a subset of the status traffic
  // already counted here, so adding them would report more events than the
  // node actually sent.
  const totalEvents = buckets.reduce(
    (sum, b) => sum + b.status + b.result + b.query + b.config,
    0,
  );
  const totalErrors = buckets.reduce((sum, b) => sum + b.error, 0);
  const isEmpty = !isLoading && n > 0 && totalEvents === 0;

  // 5 evenly-spaced HH:mm ticks under the grid. Rendered as a flex row that
  // spans the cell area (past the 60px label column) so they stay aligned when
  // the grid fills the container width responsively.
  const tickCount = 5;
  const tickLabels: string[] = [];
  if (n > 0) {
    for (let i = 0; i < tickCount; i++) {
      const idx = Math.round((i * (n - 1)) / (tickCount - 1));
      tickLabels.push(nodeFormatHHMM(buckets[idx].bucket_start));
    }
  }

  // Label column + N cells that stretch to fill the container width. minmax
  // keeps cells from collapsing below 8px (overflow-x-auto handles the rest).
  const gridTemplateColumns = `60px repeat(${Math.max(n, 1)}, minmax(8px, 1fr))`;

  return (
    <section
      aria-label="Node activity heatmap"
      className="rounded-xl border border-[color:var(--border)] bg-[color:var(--bg-2)] overflow-hidden"
    >
      {/* Header: title + interval picker */}
      <div className="flex items-center justify-between gap-3 px-4 py-2.5 border-b border-[color:var(--border)]">
        <div className="flex items-center gap-2 min-w-0">
          <h2 className="text-sm font-display font-semibold text-[color:var(--text-1)]">
            Node activity · {NODE_INTERVAL_LABEL[interval]}
          </h2>
          {/* States the error count in text as well as colour, so the row is
              not the only way to notice it. */}
          {totalErrors > 0 && (
            <span
              className="inline-flex items-center px-1.5 py-0.5 rounded-full text-[10px] font-mono-tabular font-semibold border whitespace-nowrap"
              style={{
                color: 'var(--error-bright)',
                borderColor: 'rgba(var(--error-bright-r),var(--error-bright-g),var(--error-bright-b),0.4)',
                background: 'rgba(var(--error-bright-r),var(--error-bright-g),var(--error-bright-b),0.08)',
              }}
            >
              {t('nodes.errors', { count: totalErrors })}
            </span>
          )}
        </div>
        <div
          role="tablist"
          aria-label="Activity interval"
          className="flex items-center gap-0.5 rounded-md bg-[color:var(--bg-3)] p-0.5 border border-[color:var(--border)]"
        >
          {NODE_INTERVALS.map((iv) => {
            const active = iv === interval;
            return (
              <button
                key={iv}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onIntervalChange(iv)}
                className={cn(
                  'px-2 py-0.5 rounded text-xs font-medium tabular-nums transition-colors',
                  'focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]',
                  active
                    ? 'bg-[color:var(--bg-3)] text-[color:var(--text-1)]'
                    : 'text-[color:var(--text-3)] hover:text-[color:var(--text-2)]',
                )}
              >
                {iv}
              </button>
            );
          })}
        </div>
      </div>

      {/* Grid body */}
      <div className="px-4 py-3 overflow-x-auto">
        <div
          className="grid gap-y-[2px]"
          style={{ gridTemplateColumns, columnGap: '2px' }}
        >
          {NODE_ACTIVITY_CATEGORIES.map(({ key, label, cssVar }) => (
            <NodeFragmentRow
              key={key}
              label={label}
              cssVar={cssVar}
              buckets={buckets}
              categoryKey={key}
              scale={scales[key]}
              isLoading={isLoading}
              n={n}
              bucketSeconds={bucketSeconds}
            />
          ))}
        </div>

        {/* HH:mm time-axis ticks — flex justify-between spans the cell area */}
        {!isLoading && n > 0 && (
          <div className="mt-2 ml-[60px] flex justify-between" aria-hidden>
            {tickLabels.map((label, i) => (
              <span
                key={i}
                className={cn(
                  'text-xs tabular-nums text-[color:var(--text-3)]',
                  i === 0 && '-translate-x-1/2',
                  i === tickLabels.length - 1 && 'translate-x-1/2',
                )}
              >
                {label}
              </span>
            ))}
          </div>
        )}

        {isEmpty && (
          <p className="mt-2 text-xs text-[color:var(--text-3)]">
            No activity in the {NODE_INTERVAL_LABEL[interval]}.
          </p>
        )}
      </div>

      {/* Legend strip — category dots + intensity ramp */}
      <div className="flex items-center justify-between gap-3 px-4 py-2 border-t border-[color:var(--border)]">
        <div className="flex items-center gap-3">
          {NODE_ACTIVITY_CATEGORIES.map(({ key, label, cssVar }) => (
            <span
              key={key}
              className="inline-flex items-center gap-1.5 text-xs text-[color:var(--text-3)]"
            >
              <span
                aria-hidden
                className="inline-block w-2 h-2 rounded-full"
                style={{ background: `var(${cssVar})` }}
              />
              {label}
            </span>
          ))}
        </div>
        <div className="flex items-center gap-1.5 text-xs text-[color:var(--text-3)]">
          <span>less</span>
          {[0, 1, 2, 3, 4].map((step) => (
            <span
              key={step}
              aria-hidden
              className="inline-block w-[10px] h-[10px] rounded-sm border border-[color:var(--border)]"
              style={{
                background:
                  step === 0
                    ? 'color-mix(in oklab, var(--bg-3) 40%, transparent)'
                    : `color-mix(in oklab, var(--text-2) ${Math.round(NODE_STEP_ALPHA[step] * 100)}%, transparent)`,
              }}
            />
          ))}
          <span>more</span>
        </div>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// NodeEndpointLastSeen — Redis-backed per-endpoint activity readout that sits
// under the heatmap. For each osquery endpoint (config / status / result /
// query read / query write) it shows the event total over the last 24h and the
// last hour the node touched that endpoint. This is the data the DB buckets
// collapse: the config fetches and the read/write split are only visible here.
// ---------------------------------------------------------------------------
interface NodeEndpointLastSeenProps {
  series?: NodeTileSeries;
  isLoading: boolean;
}

function NodeEndpointLastSeen({ series, isLoading }: NodeEndpointLastSeenProps) {
  const bucketSeconds = series?.bucket_seconds ?? 3600;
  const items: KvItem[] = TILE_CATEGORIES.map((cat: TileCategory) => {
    const total = series ? tileCategoryTotal(series, cat) : 0;
    const last = series ? tileLastSeen(series, cat) : null;
    // Errors are the one category worth colouring: every other row is normal
    // endpoint traffic where a number is just a number. Only once there is
    // something to report — a permanently red row stops being a signal.
    const alarming = cat === 'status_error' && total > 0;
    return {
      label: TILE_CATEGORY_LABELS[cat],
      value: isLoading ? (
        <Skeleton className="h-4 w-28" />
      ) : (
        <span className="inline-flex items-baseline gap-2">
          <span
            className={alarming ? 'font-semibold' : 'text-[color:var(--text-1)]'}
            style={alarming ? { color: 'var(--error-bright)' } : undefined}
            title={last ? `${formatAbsolute(last)} · ${total} events` : 'No activity in the last 24h'}
          >
            {last ? formatBucketAgo(last, bucketSeconds) : 'No activity'}
          </span>
          <span
            className={alarming ? 'font-semibold' : 'text-[color:var(--text-3)]'}
            style={alarming ? { color: 'var(--error-bright)' } : undefined}
          >
            {total} {cat === 'status_error' ? 'errors' : 'events'} in 24h
          </span>
        </span>
      ),
    };
  });

  return (
    <KvGrid
      title="Endpoint last seen · 24h"
      items={items}
      cols={3}
    />
  );
}

/**
 * One label + N-cells row inside the heatmap grid. Rendered as a sibling
 * fragment so the parent grid lays out label and cells together.
 */
function NodeFragmentRow({
  label,
  cssVar,
  buckets,
  categoryKey,
  scale,
  isLoading,
  n,
  bucketSeconds,
}: {
  label: string;
  cssVar: string;
  buckets: NodeHeatmapBucket[];
  categoryKey: NodeActivityCategoryKey;
  scale: (c: number) => number;
  isLoading: boolean;
  n: number;
  bucketSeconds: number;
}) {
  // Skeleton: render a fixed-width placeholder row so the panel doesn't jump
  // around when the query resolves.
  const skeletonN = isLoading || n === 0 ? NODE_ACTIVITY_COLUMNS : n;
  return (
    <>
      <span className="text-xs font-medium uppercase tracking-[0.1em] text-[color:var(--text-3)] self-center pr-2">
        {label}
      </span>
      {isLoading || n === 0
        ? Array.from({ length: skeletonN }).map((_, i) => (
            <span
              key={i}
              aria-hidden
              className="block w-full aspect-square rounded-[2px] animate-pulse bg-[color:var(--bg-3)]/40"
            />
          ))
        : buckets.map((b, i) => {
            const count = b[categoryKey];
            const step = scale(count);
            const endIso = new Date(
              new Date(b.bucket_start).getTime() + bucketSeconds * 1000,
            ).toISOString();
            const title =
              `${nodeFormatHHMM(b.bucket_start)} – ${nodeFormatHHMM(endIso)}\n` +
              `status ${b.status} · result ${b.result} · query ${b.query} · config ${b.config}`;
            return (
              <span
                key={i}
                title={title}
                aria-label={`${label} ${count} at ${nodeFormatHHMM(b.bucket_start)}`}
                className="block w-full aspect-square rounded-[2px]"
                style={{ background: nodeCellBackground(cssVar, step) }}
              />
            );
          })}
    </>
  );
}

export default NodeDetailPage;


// ---------------------------------------------------------------------------
// PostureTab — security & compliance posture from scheduled prefixed queries.
// ---------------------------------------------------------------------------
function PostureTab({ env, uuid }: { env: string; uuid: string }) {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ['node-posture', env, uuid],
    queryFn: () => getNodePosture(env, uuid),
    staleTime: 30_000,
    retry: 1,
  });
  const { data: scoreData, isError: scoreFailed } = useQuery({
    queryKey: ['node-posture-score', env, uuid],
    queryFn: () => getNodePostureScore(env, uuid),
    staleTime: 30_000,
    retry: 1,
  });
  // Controls the operator has unchecked out of the risk calculation. Empty
  // by default so the displayed score starts identical to the server's.
  const [excludedControls, setExcludedControls] = useState<Set<string>>(() => new Set());
  useEffect(() => setExcludedControls(new Set()), [uuid]);
  // The radar follows the same checkboxes as the score. Null means no controls.
  const countedControls = useMemo(
    () => scoreData && (scoreData.controls?.filter((c) => !excludedControls.has(controlKey(c))) ?? null),
    [scoreData, excludedControls],
  );

  if (isLoading) {
    return (
      <div className="p-4 space-y-3">
        {Array.from({ length: 4 }).map((_, i) => (
          <Skeleton key={i} className="h-16 w-full" />
        ))}
      </div>
    );
  }

  if (isError) {
    return (
      <EmptyState
        icon={
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
            <circle cx="12" cy="12" r="10" />
            <path d="M12 8v4M12 16h.01" />
          </svg>
        }
        title={error instanceof Error ? error.message : 'Failed to load posture'}
      />
    );
  }

  if (!data || data.length === 0) {
    return (
      <EmptyState
        icon={
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">
            <path d="M9 12h6M9 16h6M9 8h6M5 3h14a2 2 0 012 2v14a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2z" />
          </svg>
        }
        title="No posture data."
        description="Add scheduled queries prefixed with osctrl:posture: to the environment's schedule config to collect compliance data."
      />
    );
  }

  return (
    <div className="overflow-auto p-4 space-y-3">
      {scoreData && (
        <PostureScorePanel
          score={scoreData}
          excludedControls={excludedControls}
          onToggleControl={(key) =>
            setExcludedControls((prev) => {
              const next = new Set(prev);
              if (next.has(key)) next.delete(key);
              else next.add(key);
              return next;
            })
          }
        />
      )}
      {(scoreData || scoreFailed) && (
        <Suspense
          fallback={<div aria-hidden className="h-[404px] animate-pulse rounded-lg bg-[color:var(--bg-3)]" />}
        >
          <PostureRadar controls={countedControls} isError={scoreFailed} />
        </Suspense>
      )}
      {data.map((item) => (
        <PostureCard key={item.category} item={item} />
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// PostureScorePanel — risk score gauge + control summary
// ---------------------------------------------------------------------------
function PostureScorePanel({
  score,
  excludedControls,
  onToggleControl,
}: {
  score: PostureScore;
  excludedControls: Set<string>;
  onToggleControl: (key: string) => void;
}) {
  const controls = useMemo(() => score.controls ?? [], [score.controls]);
  // The gauge, badge and counts always reflect only the checked controls —
  // recomputed client-side from the server's own per-control score/max_score,
  // never re-derived from raw posture rows. With nothing unchecked this is
  // byte-for-byte the server's PostureScore.
  const included = useMemo(
    () => new Set(controls.map(controlKey).filter((key) => !excludedControls.has(key))),
    [controls, excludedControls],
  );
  const displayed = useMemo(() => recomputePostureScore(score, included), [score, included]);

  const riskColors: Record<string, string> = {
    low: 'var(--success)',
    medium: 'var(--warning)',
    high: 'var(--danger)',
    critical: 'var(--danger)',
  };
  const riskColor = riskColors[displayed.risk_level] ?? 'var(--text-3)';
  const allExcluded = controls.length > 0 && included.size === 0;

  return (
    <div className="rounded-lg border border-[color:var(--border)] bg-[color:var(--bg-2)] overflow-hidden">
      {/* Score header */}
      <div className="flex items-center gap-4 px-4 py-3 border-b border-[color:var(--border)]">
        {/* Score gauge */}
        <div className="relative flex-shrink-0">
          <svg width="64" height="64" viewBox="0 0 64 64">
            <circle cx="32" cy="32" r="28" fill="none" stroke="var(--bg-3)" strokeWidth="6" />
            <circle
              cx="32" cy="32" r="28" fill="none"
              stroke={riskColor} strokeWidth="6"
              strokeDasharray={`${(displayed.total_score / 100) * 176} 176`}
              strokeLinecap="round"
              transform="rotate(-90 32 32)"
            />
          </svg>
          <span
            className="absolute inset-0 flex items-center justify-center text-lg font-bold tabular-nums"
            style={{ color: riskColor }}
          >
            {displayed.total_score}
          </span>
        </div>
        {/* Summary */}
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <span className="text-sm font-display font-semibold text-[color:var(--text-1)]">
              Risk score
            </span>
            <StatusBadge
              variant={displayed.risk_level === 'low' ? 'success' : displayed.risk_level === 'medium' ? 'warning' : 'danger'}
              label={displayed.risk_level.charAt(0).toUpperCase() + displayed.risk_level.slice(1)}
            />
            {excludedControls.size > 0 && (
              <span className="text-xs text-[color:var(--text-3)]" title="Unchecked controls below are excluded from this score">
                {included.size}/{controls.length} checks counted
              </span>
            )}
          </div>
          <div className="flex items-center gap-3 mt-1 text-xs tabular-nums">
            <span className="text-[color:var(--success)]">{displayed.pass_count} pass</span>
            <span className="text-[color:var(--warning)]">{displayed.warn_count} warn</span>
            <span className="text-[color:var(--danger)]">{displayed.fail_count} fail</span>
          </div>
          {allExcluded && (
            <p className="mt-1 text-xs text-[color:var(--text-3)]">
              Every check is unchecked — check at least one to see a score.
            </p>
          )}
        </div>
      </div>
      {/* Control results */}
      <div className="divide-y divide-[color:var(--border)]">
        {controls.map((ctrl) => {
          const key = controlKey(ctrl);
          const checked = !excludedControls.has(key);
          const statusColor = ctrl.status === 'pass' ? 'var(--success)' : ctrl.status === 'warn' ? 'var(--warning)' : 'var(--danger)';
          return (
            <label
              key={key}
              className={cn(
                'px-4 py-2 flex items-start gap-3 cursor-pointer hover:bg-[color:var(--bg-3)] transition-colors',
                !checked && 'opacity-50',
              )}
            >
              <input
                type="checkbox"
                checked={checked}
                onChange={() => onToggleControl(key)}
                className="mt-0.5 flex-shrink-0 accent-[color:var(--signal)]"
                aria-label={`Include ${ctrl.title} in risk score`}
              />
              <span
                className="flex-shrink-0 mt-1.5 inline-block w-2 h-2 rounded-full"
                style={{ background: statusColor }}
              />
              <div className="flex-1 min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-medium text-[color:var(--text-1)]">{ctrl.title}</span>
                  <span className="text-xs font-mono-tabular text-[color:var(--text-3)] px-1 rounded bg-[color:var(--bg-3)]">{ctrl.control_id}</span>
                  <span className="text-xs text-[color:var(--text-3)]">{ctrl.framework}</span>
                </div>
                <p className="text-xs text-[color:var(--text-3)] mt-0.5">{ctrl.detail}</p>
              </div>
              {ctrl.score > 0 && (
                <span className="flex-shrink-0 text-xs tabular-nums font-semibold" style={{ color: statusColor }}>
                  +{ctrl.score}
                </span>
              )}
            </label>
          );
        })}
      </div>
    </div>
  );
}

function PostureCard({ item }: { item: NodePosture }) {
  const [expanded, setExpanded] = useState(false);
  const summary = (() => {
    try {
      return JSON.parse(item.summary) as Record<string, unknown>[];
    } catch {
      return [];
    }
  })();

  return (
    <div className="rounded-lg border border-[color:var(--border)] bg-[color:var(--bg-2)] overflow-hidden">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        className="w-full flex items-center justify-between px-4 py-2.5 hover:bg-[color:var(--bg-3)] transition-colors"
      >
        <div className="flex items-center gap-2">
          <span className="text-sm font-display font-semibold text-[color:var(--text-1)]">
            {item.category}
          </span>
          <span className="text-xs tabular-nums text-[color:var(--text-3)]">
            {item.row_count} row{item.row_count !== 1 ? 's' : ''}
          </span>
        </div>
        <div className="flex items-center gap-2 text-xs tabular-nums text-[color:var(--text-3)]">
          <span title={item.last_seen}>{formatRelative(item.last_seen)}</span>
          <svg className={cn('w-3.5 h-3.5 transition-transform', expanded && 'rotate-180')} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
            <path d="M6 9l6 6 6-6" />
          </svg>
        </div>
      </button>
      {expanded && summary.length > 0 && (
        <div className="border-t border-[color:var(--border)] overflow-auto max-h-64">
          <table className="w-full text-xs border-collapse">
            <tbody>
              {summary.map((row, i) => {
                const entries = Object.entries(row);
                return (
                  <tr key={i} className="border-b border-[color:var(--border)] last:border-b-0">
                    {entries.map(([col, val]) => (
                      <td key={col} className="px-3 py-1.5 font-mono-tabular text-[color:var(--text-2)] break-all">
                        <span className="text-[color:var(--text-3)] mr-1">{col}:</span>
                        {typeof val === 'string' ? val : JSON.stringify(val)}
                      </td>
                    ))}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
