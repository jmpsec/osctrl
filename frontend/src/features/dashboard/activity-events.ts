import { useQuery } from '@tanstack/react-query';
import { listAuditLogs, LOG_TYPE, type AuditLogView } from '$/api/audit';
import { canSeePage } from '$/lib/access';
import { useMe } from '$/lib/useMe';
import type { ActivityInterval } from './activity-chart-option';

export type ActivityEventKind = 'query' | 'carve' | 'config';

/** Audit text is untrusted. Render it as text only. */
export interface ActivityEvent {
  id: number;
  kind: ActivityEventKind;
  /** Epoch milliseconds. */
  time: number;
  username: string;
  /** The SQL, carved path or configuration action, without the audit preamble. */
  detail: string;
}

export interface ActivityEvents {
  items: ActivityEvent[];
  status: 'loading' | 'ready' | 'error';
  /** The server returns only the viewer's own entries. */
  ownEntriesOnly: boolean;
  /**
   * Set when there were more audit entries than are loaded: events before this
   * time may be missing.
   */
  completeSince: number | null;
}

export const HOUR_MS = 60 * 60 * 1000;
export const INTERVAL_HOURS: Record<ActivityInterval, number> = {
  '12h': 12,
  '24h': 24,
  '7d': 7 * 24,
};

export interface TimeRange {
  from: number;
  to: number;
}

/** Activity is counted in UTC hours, so times are compared by the hour they start in. */
export function hourOf(time: number): number {
  return Math.floor(time / HOUR_MS) * HOUR_MS;
}

/** The first and last hour the chart shows. The last one is still filling. */
export function activityWindow(interval: ActivityInterval, now: number): TimeRange {
  const to = hourOf(now);
  return { from: to - (INTERVAL_HOURS[interval] - 1) * HOUR_MS, to };
}

const PAGE_SIZE = 500; // The server's maximum.
const MAX_PAGES = 4;
const REFRESH_MS = 60_000;
/** Re-read on each refresh, for rows that were saved late or out of order. */
const OVERLAP_MS = 60_000;
const NO_EVENTS: ActivityEvent[] = [];
const INFO_SEVERITY = 1;

const SOURCES: Array<{ kind: ActivityEventKind; logType: number }> = [
  { kind: 'query', logType: LOG_TYPE.Query },
  { kind: 'carve', logType: LOG_TYPE.Carve },
  { kind: 'config', logType: LOG_TYPE.Environment },
];

/**
 * Recognizes the audit rows that mean a query or carve was launched or the
 * osquery configuration changed, and returns null for any other row.
 *
 * The log type alone is not enough. Query rows also cover saved queries,
 * console commands and deletions; carve rows cover downloads; environment rows
 * cover enrollment, packages, Santa and denied access. The wording comes from
 * NewQuery, NewCarve and ConfAction in pkg/auditlog and the ConfAction callers
 * in cmd/api and cmd/cli. Matching from the start, with the row's own username,
 * keeps text inside a query or path from passing for an action.
 */
export function toActivityEvent(row: AuditLogView): ActivityEvent | null {
  const time = Date.parse(row.created_at);
  if (row.severity !== INFO_SEVERITY || Number.isNaN(time)) return null;

  const after = (preamble: string) => {
    const prefix = `user ${row.username} ${preamble}`;
    return row.line.startsWith(prefix) ? row.line.slice(prefix.length) : null;
  };
  const event = (kind: ActivityEventKind, detail: string): ActivityEvent => ({
    id: row.id,
    kind,
    time,
    username: row.username,
    detail,
  });

  if (row.log_type === LOG_TYPE.Query) {
    const query = after('created new query: ');
    return query === null ? null : event('query', query);
  }
  if (row.log_type === LOG_TYPE.Carve) {
    const path = after('created new carve for: ');
    return path === null ? null : event('carve', path);
  }
  if (row.log_type === LOG_TYPE.Environment) {
    const action = after('performed configuration action: ');
    return action !== null && /^(config|intervals) patch on env /.test(action)
      ? event('config', action)
      : null;
  }
  return null;
}

/** Loads one log type, newest first, up to the page limit. */
async function loadRows(logType: number, envUuid: string, range: TimeRange) {
  const rows: AuditLogView[] = [];
  let totalPages = 1;
  let page = 0;
  while (page < Math.min(totalPages, MAX_PAGES)) {
    page += 1;
    const response = await listAuditLogs({
      env_uuid: envUuid,
      type: logType,
      since: new Date(range.from).toISOString(),
      // Fixed for all pages, so rows added meanwhile do not shift them.
      until: new Date(range.to).toISOString(),
      page,
      page_size: PAGE_SIZE,
    });
    rows.push(...response.items);
    totalPages = response.total_pages;
  }
  const oldest = rows.at(-1);
  return {
    rows,
    completeSince: totalPages > MAX_PAGES && oldest ? Date.parse(oldest.created_at) : null,
  };
}

export interface LoadedEvents extends Pick<ActivityEvents, 'items' | 'completeSince'> {
  /** Time of the newest row read from each source, by the server's clock. */
  newest: Array<number | null>;
}

/** Given an earlier result for the same view, requests only the rows added since. */
export async function loadActivityEvents(
  envUuid: string,
  interval: ActivityInterval,
  now = Date.now(),
  previous?: LoadedEvents,
): Promise<LoadedEvents> {
  const { from } = activityWindow(interval, now);
  const loaded = await Promise.all(
    SOURCES.map(({ logType }, source) => {
      const newest = previous?.newest[source] ?? from;
      return loadRows(logType, envUuid, { from: Math.max(from, newest - OVERLAP_MS), to: now });
    }),
  );

  const byId = new Map<number, ActivityEvent>();
  for (const event of previous?.items ?? []) {
    if (event.time >= from) byId.set(event.id, event);
  }
  for (const { rows } of loaded) {
    for (const row of rows) {
      const event = toActivityEvent(row);
      if (event) byId.set(event.id, event);
    }
  }
  const limits = [previous?.completeSince, ...loaded.map(({ completeSince }) => completeSince)]
    .filter((time) => time != null && time > from) as number[];
  return {
    items: [...byId.values()].sort((a, b) => b.time - a.time),
    completeSince: limits.length > 0 ? Math.max(...limits) : null,
    newest: loaded.map(({ rows }, source) =>
      rows.length > 0 ? Date.parse(rows[0].created_at) : (previous?.newest[source] ?? null)),
  };
}

/** Query launches, carves and configuration changes in one environment. */
export function useActivityEvents(envUuid: string, interval: ActivityInterval): ActivityEvents {
  const { data: me } = useMe();
  const { data, isError } = useQuery({
    queryKey: ['dashboard-activity-events', envUuid, interval],
    queryFn: ({ client, queryKey }) =>
      loadActivityEvents(
        envUuid,
        interval,
        Date.now(),
        client.getQueryData<LoadedEvents>(queryKey),
      ),
    enabled: !!envUuid,
    refetchInterval: REFRESH_MS,
    refetchIntervalInBackground: false,
    retry: 1,
  });

  return {
    // The same array every time, because the chart redraws when it changes.
    items: data?.items ?? NO_EVENTS,
    // Until the viewer is known, it is not known whose entries these are.
    status: isError ? 'error' : data && me ? 'ready' : 'loading',
    ownEntriesOnly: !!me && !canSeePage(me, 'auditAll'),
    completeSince: data?.completeSince ?? null,
  };
}
