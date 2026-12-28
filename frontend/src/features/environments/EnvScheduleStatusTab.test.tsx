import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { EnvScheduleStatusTab } from './EnvScheduleStatusTab';

const api = vi.hoisted(() => ({ getScheduleStatus: vi.fn() }));
vi.mock('$/api/environments', () => api);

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
        { pack: 'ir', query: 'cron', interval: 86400, snapshot: false, hosts: 3, reporting: 0, failing: 2, last_error: 'no such table: x', last_error_at: ago(10) },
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
    expect(cron).toHaveTextContent('2 hosts, last 10m ago');
    expect(cron).toHaveTextContent('no such table: x');
    expect(screen.getByRole('row', { name: /registry/ })).toHaveTextContent('No matching hosts');
    expect(api.getScheduleStatus).toHaveBeenCalledWith('prod', 24);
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
