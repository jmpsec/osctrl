import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { renderHook, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { listAuditLogs, type AuditLogsQuery, type AuditLogView } from '$/api/audit';
import { getMe } from '$/api/users';
import {
  loadActivityEvents,
  toActivityEvent,
  useActivityEvents,
  type LoadedEvents,
} from './activity-events';

vi.mock('$/api/audit', async (original) => ({
  ...(await original<typeof import('$/api/audit')>()),
  listAuditLogs: vi.fn(),
}));
vi.mock('$/api/users', () => ({ getMe: vi.fn() }));

const NOW = Date.UTC(2026, 2, 14, 12, 25);

function row(overrides: Partial<AuditLogView> = {}): AuditLogView {
  return {
    id: 1,
    created_at: '2026-03-14T11:10:00Z',
    service: 'osctrl-api',
    username: 'alice',
    line: 'user alice created new query: SELECT 1;',
    log_type: 4,
    severity: 1,
    source_ip: '',
    environment_id: 1,
    ...overrides,
  };
}

function page(items: AuditLogView[], totalPages = 1) {
  return { items, page: 1, page_size: 500, total_items: items.length, total_pages: totalPages };
}

beforeEach(() => {
  vi.mocked(listAuditLogs).mockReset().mockResolvedValue(page([]));
  vi.mocked(getMe).mockReset().mockResolvedValue({ admin: true } as never);
});

describe('toActivityEvent', () => {
  it.each<[string, Partial<AuditLogView>, string, string]>([
    ['a query launch', {}, 'query', 'SELECT 1;'],
    ['a CLI query launch', {
      username: 'env: bob', line: 'user env: bob created new query: SELECT 2;',
    }, 'query', 'SELECT 2;'],
    ['a carve launch', { log_type: 5, line: 'user alice created new carve for: /etc/hosts' }, 'carve', '/etc/hosts'],
    ['a config patch', {
      log_type: 7, line: 'user alice performed configuration action: config patch on env prod',
    }, 'config', 'config patch on env prod'],
    ['an interval change', {
      log_type: 7,
      line: 'user alice performed configuration action: intervals patch on env prod: config=1 log=2 query=3',
    }, 'config', 'intervals patch on env prod: config=1 log=2 query=3'],
  ])('recognizes %s', (_name, overrides, kind, detail) => {
    expect(toActivityEvent(row(overrides))).toMatchObject({ kind, detail, time: Date.UTC(2026, 2, 14, 11, 10) });
  });

  it.each<[string, Partial<AuditLogView>]>([
    ['query deletion', { line: 'user alice performed query action: delete query q1' }],
    ['console command', { line: 'user alice performed query action: console command ls' }],
    ['saved query', { line: 'user alice performed saved-query action: create q1' }],
    ['carve download', { log_type: 5, line: 'user alice performed carve action: download c1' }],
    ['package change', { log_type: 7, line: 'user alice performed configuration action: add package deb/amd64 to env prod' }],
    ['enrollment change', { log_type: 7, line: 'user alice performed environment action: extend enrollment for environment prod' }],
    ['denied access', { severity: 2, line: 'denied access for user alice to /queries: no' }],
    ['MCP call that repeats the query entry', { log_type: 11, line: 'agent called run_query({})' }],
    ['launch text inside another action', {
      line: 'user alice performed saved-query action: create user alice created new query: x',
    }],
    ['unreadable date', { created_at: 'soon' }],
  ])('leaves out a %s', (_name, overrides) => {
    expect(toActivityEvent(row(overrides))).toBeNull();
  });
});

describe('loadActivityEvents', () => {
  it('asks for one environment, the charted hours and only the relevant types', async () => {
    await loadActivityEvents('env-1', '24h', NOW);

    const queries = vi.mocked(listAuditLogs).mock.calls.map(([query]) => query);
    expect(queries.map((query) => query?.type)).toEqual([4, 5, 7]);
    for (const query of queries) {
      expect(query).toMatchObject({
        env_uuid: 'env-1',
        since: '2026-03-13T13:00:00.000Z',
        until: '2026-03-14T12:25:00.000Z',
        page_size: 500,
      });
    }
  });

  it('reads every page, newest first and without repeats', async () => {
    vi.mocked(listAuditLogs).mockImplementation(async (query: AuditLogsQuery = {}) => {
      if (query.type !== 4) return page([]);
      return query.page === 1
        ? page([row({ id: 3 }), row({ id: 2, created_at: '2026-03-14T10:00:00Z' })], 2)
        : page([row({ id: 2, created_at: '2026-03-14T10:00:00Z' }), row({ id: 1, created_at: '2026-03-14T09:00:00Z' })], 2);
    });

    const { items, completeSince } = await loadActivityEvents('env-1', '24h', NOW);
    expect(items.map(({ id }) => id)).toEqual([3, 2, 1]);
    expect(completeSince).toBeNull();
  });

  it('stops at the page limit and says from when the events are complete', async () => {
    vi.mocked(listAuditLogs).mockImplementation(async (query: AuditLogsQuery = {}) => (
      query.type === 4
        ? page([row({ id: query.page, created_at: `2026-03-14T0${9 - query.page!}:00:00Z` })], 9)
        : page([])
    ));

    const { completeSince } = await loadActivityEvents('env-1', '24h', NOW);
    expect(listAuditLogs).toHaveBeenCalledTimes(4 + 2);
    expect(completeSince).toBe(Date.UTC(2026, 2, 14, 5));
  });
});

describe('refreshing', () => {
  const load = (now: number, previous?: LoadedEvents) =>
    loadActivityEvents('env-1', '24h', now, previous);

  it('asks only for rows since the newest one read, and keeps the rest', async () => {
    vi.mocked(listAuditLogs).mockImplementation(async (query: AuditLogsQuery = {}) => (
      query.type === 4
        ? page([row({ id: 2 }), row({ id: 1, created_at: '2026-03-13T13:30:00Z' })])
        : page([])
    ));
    const first = await load(NOW);

    vi.mocked(listAuditLogs).mockClear().mockImplementation(async (query: AuditLogsQuery = {}) => (
      query.type === 4
        ? page([row({ id: 3, created_at: '2026-03-14T12:59:00Z' }), row({ id: 2 })])
        : page([])
    ));
    const second = await load(NOW + 60 * 60_000, first);

    // A minute before the newest row. Types without rows still read the window.
    expect(vi.mocked(listAuditLogs).mock.calls.map(([query]) => query?.since)).toEqual([
      '2026-03-14T11:09:00.000Z', '2026-03-13T14:00:00.000Z', '2026-03-13T14:00:00.000Z',
    ]);
    // Row 1 has left the window by now.
    expect(second.items.map(({ id }) => id)).toEqual([3, 2]);
  });

  it('remembers rows it could not load until they leave the window', async () => {
    const previous = { items: [], newest: [NOW, null, null], completeSince: NOW - 2 * 60 * 60_000 };
    expect((await load(NOW, previous)).completeSince).toBe(previous.completeSince);
    expect((await load(NOW + 24 * 60 * 60_000, previous)).completeSince).toBeNull();
  });
});

describe('useActivityEvents', () => {
  function renderEvents(env = 'env-1') {
    const client = new QueryClient({ defaultOptions: { queries: { retryDelay: 0 } } });
    return renderHook(() => useActivityEvents(env, '24h'), {
      wrapper: ({ children }: { children: ReactNode }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      ),
    });
  }

  it.each([[{ admin: true }, false], [{ read_only_admin: true }, false], [{ admin: false }, true]])(
    'knows whether %o sees only their own entries',
    async (me, ownEntriesOnly) => {
      vi.mocked(getMe).mockResolvedValue(me as never);
      vi.mocked(listAuditLogs).mockResolvedValue(page([row()]));
      const { result } = renderEvents();
      expect(result.current.status).toBe('loading');
      await waitFor(() => expect(result.current.status).toBe('ready'));
      expect(result.current).toMatchObject({ ownEntriesOnly, items: [{ id: 1 }] });
    },
  );

  it('reports a failed request without throwing', async () => {
    vi.mocked(listAuditLogs).mockRejectedValue(new Error('down'));
    const { result } = renderEvents();
    await waitFor(() => expect(result.current.status).toBe('error'));
    expect(result.current.items).toEqual([]);
  });

  it('waits for an environment', () => {
    const { result, rerender } = renderEvents('');
    const { items } = result.current;
    rerender();
    // The chart redraws when this changes.
    expect(result.current.items).toBe(items);
    expect(listAuditLogs).not.toHaveBeenCalled();
  });
});
