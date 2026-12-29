import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { EnvScheduleStatusTab } from './EnvScheduleStatusTab';

const api = vi.hoisted(() => ({ getScheduleStatus: vi.fn(), getScheduleResults: vi.fn() }));
vi.mock('$/api/environments', () => api);
vi.mock('@tanstack/react-router', () => ({
  Link: ({ children, params }: { children: ReactNode; params: { uuid: string } }) => <a href={`/nodes/${params.uuid}`}>{children}</a>,
}));

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();

function renderTab() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <EnvScheduleStatusTab env="prod" />
    </QueryClientProvider>,
  );
}

describe('EnvScheduleStatusTab', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.getScheduleStatus.mockResolvedValue({
      since: ago(1440),
      has_logs: true,
      queries: [
        { query: 'uptime', interval: 60, snapshot: true, hosts: 12, reporting: 8, last_result: ago(5), failing: 0 },
        { query: 'users', interval: 3600, snapshot: false, shard: 25, hosts: 12, reporting: 0, failing: 0 },
        { pack: 'ir', query: 'cron', interval: 86400, snapshot: false, tags: ['web', 'db'], hosts: 3, reporting: 0, failing: 2, last_error: 'no such table: x', last_error_at: ago(10) },
        { pack: 'ir', query: 'registry', interval: 60, snapshot: true, hosts: 0, reporting: 0, failing: 0 },
      ],
    });
  });

  it('shows results and errors per query', async () => {
    renderTab();
    const uptime = await screen.findByRole('row', { name: /uptime/ });
    expect(uptime).toHaveTextContent('8 of 12');
    expect(within(uptime).getByText('5m')).toBeInTheDocument();
    expect(within(uptime).getByText('None')).toBeInTheDocument();
    const users = screen.getByRole('row', { name: /users/ });
    expect(users).toHaveTextContent('0 of 12');
    expect(users).toHaveTextContent('set to run on 25%');
    const cron = screen.getByRole('row', { name: /cron/ });
    expect(cron).toHaveTextContent('ir');
    expect(cron).toHaveTextContent('0 of 3only hosts tagged web or db');
    expect(cron).toHaveTextContent('2 hosts, last 10m ago');
    expect(cron).toHaveTextContent('no such table: x');
    expect(screen.getByRole('row', { name: /registry/ })).toHaveTextContent('No matching hosts');
    expect(api.getScheduleStatus).toHaveBeenCalledWith('prod', 24);
  });

  it('opens the results of a query, and older ones on request', async () => {
    api.getScheduleResults
      .mockResolvedValueOnce({
        items: [
          { id: 9, created_at: ago(5), uuid: 'AAA', hostname: 'web-1', action: 'snapshot', rows: [{ port: '22', pid: 1 }, { port: '80' }], total_rows: 40 },
          { id: 8, created_at: ago(6), uuid: 'BBB', hostname: '', action: 'removed', rows: [{ port: '443' }], total_rows: 1 },
          { id: 7, created_at: ago(7), uuid: 'AAA', hostname: 'web-1', action: 'snapshot', rows: [], total_rows: 0 },
        ],
        next: 7,
      })
      .mockResolvedValueOnce({ items: [{ id: 3, created_at: ago(60), uuid: 'AAA', hostname: 'web-1', action: 'added', rows: [{ port: '8080' }], total_rows: 1 }], next: 0 });
    renderTab();
    await userEvent.click(await screen.findByRole('button', { name: 'View results of uptime' }));
    const dialog = await screen.findByRole('dialog', { name: 'Results of uptime' });
    const items = await within(dialog).findAllByRole('listitem');
    expect(items).toHaveLength(3);
    expect(within(items[0]).getByRole('link', { name: 'web-1' })).toHaveAttribute('href', '/nodes/AAA');
    expect(within(items[0]).getAllByRole('columnheader').map((h) => h.textContent)).toEqual(['port', 'pid']);
    expect(items[0]).toHaveTextContent('First 2 of 40 rows');
    expect(items[1]).toHaveTextContent('BBB');
    expect(within(items[1]).queryByRole('link')).not.toBeInTheDocument();
    expect(items[1]).toHaveTextContent('Removed');
    expect(items[2]).toHaveTextContent('No rows');
    expect(api.getScheduleResults).toHaveBeenCalledWith('prod', expect.objectContaining({ query: 'uptime' }), 24, 0);

    await userEvent.click(within(dialog).getByRole('button', { name: 'Load older results' }));
    expect(await within(dialog).findByText('8080')).toBeInTheDocument();
    expect(api.getScheduleResults).toHaveBeenLastCalledWith('prod', expect.objectContaining({ query: 'uptime' }), 24, 7);
    expect(within(dialog).queryByRole('button', { name: 'Load older results' })).not.toBeInTheDocument();
    // Only queries with results in the period have something to open.
    expect(screen.queryByRole('button', { name: 'View results of users' })).not.toBeInTheDocument();
  });

  it('says when the results cannot be read or are gone', async () => {
    api.getScheduleResults.mockRejectedValueOnce(new Error('took too long'));
    renderTab();
    await userEvent.click(await screen.findByRole('button', { name: 'View results of uptime' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('took too long');
    await userEvent.keyboard('{Escape}');
    api.getScheduleResults.mockResolvedValueOnce({ items: [], next: 0 });
    await userEvent.click(screen.getByRole('button', { name: 'View results of uptime' }));
    expect(await screen.findByText(/no results in this period/i)).toBeInTheDocument();
  });

  it('looks back a week', async () => {
    renderTab();
    await userEvent.selectOptions(await screen.findByLabelText('Period'), 'Last 7 days');
    expect(api.getScheduleStatus).toHaveBeenLastCalledWith('prod', 168);
    expect(await screen.findByRole('row', { name: /uptime/ })).toBeInTheDocument();
  });

  it('says when there are no logs to read, instead of showing zeros', async () => {
    api.getScheduleStatus.mockResolvedValue({ since: ago(1440), has_logs: false, queries: [{ query: 'uptime', interval: 60, snapshot: true, hosts: 12, reporting: 0, failing: 0 }] });
    renderTab();
    expect(await screen.findByText(/no logs from this environment/i)).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Period')).toBeInTheDocument();
  });

  it('handles an empty schedule and a failed read', async () => {
    api.getScheduleStatus.mockResolvedValueOnce({ since: ago(1440), has_logs: true, queries: [] });
    renderTab();
    expect(await screen.findByText(/no scheduled queries/i)).toBeInTheDocument();
    api.getScheduleStatus.mockRejectedValueOnce(new Error('took too long'));
    await userEvent.selectOptions(screen.getByLabelText('Period'), 'Last 7 days');
    expect(await screen.findByRole('alert')).toHaveTextContent('took too long');
  });
});
