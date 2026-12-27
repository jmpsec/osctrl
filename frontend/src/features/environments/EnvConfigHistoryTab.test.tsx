import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { EnvConfigHistoryTab } from './EnvConfigHistoryTab';
import type { ConfigVersion } from '$/api/types';

const api = vi.hoisted(() => ({
  listConfigVersions: vi.fn(),
  getConfigVersion: vi.fn(),
  restoreConfigVersion: vi.fn(),
  getEnvironmentConfig: vi.fn(),
}));
vi.mock('$/api/environments', () => api);

const version = (o: Partial<ConfigVersion>): ConfigVersion => ({
  id: 1, created_at: '2026-01-01T00:00:00Z', environment_id: 1, username: '', changed: '', restored_from: 0, ...o,
});
const conf = { options: '{}', schedule: '{"new":1}', packs: '{}', decorators: '{}', atc: '{}', flags: '--x=1' };

function renderTab(props: Partial<Parameters<typeof EnvConfigHistoryTab>[0]> = {}) {
  const onRestored = vi.fn();
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <EnvConfigHistoryTab env="prod" hasUnsaved={false} onRestored={onRestored} {...props} />
    </QueryClientProvider>,
  );
  return onRestored;
}

describe('EnvConfigHistoryTab', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.listConfigVersions.mockResolvedValue([
      version({ id: 9, username: 'bob', changed: 'schedule', restored_from: 3 }),
      version({ id: 8, username: 'ana', changed: 'options,schedule' }),
      version({ id: 7 }),
    ]);
    api.getConfigVersion.mockResolvedValue(version({ id: 8, username: 'ana', ...conf, schedule: '{"old":1}' }));
    api.getEnvironmentConfig.mockResolvedValue(conf);
    api.restoreConfigVersion.mockResolvedValue({ ...conf, schedule: '{"old":1}' });
  });

  it('lists who changed what', async () => {
    renderTab();
    const rows = await screen.findAllByRole('listitem');
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent(/Restored version 3/);
    expect(rows[0]).toHaveTextContent(/bob/);
    expect(rows[1]).toHaveTextContent(/Changed options, schedule/);
    expect(rows[2]).toHaveTextContent(/Configuration before the first recorded change/);
  });

  it('compares a version with the current configuration, then restores it after confirming', async () => {
    const onRestored = renderTab();
    await userEvent.click(await screen.findByRole('button', { name: 'Compare version 8' }));
    expect(await screen.findByText('{"old":1}')).toBeInTheDocument();
    expect(screen.getByText('{"new":1}')).toBeInTheDocument();
    expect(screen.queryByText('Packs')).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Restore version 8' }));
    expect(api.restoreConfigVersion).not.toHaveBeenCalled();
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Restore' }));
    await waitFor(() => expect(onRestored).toHaveBeenCalledWith({ ...conf, schedule: '{"old":1}' }));
    expect(api.restoreConfigVersion).toHaveBeenCalledWith('prod', 8);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('does not restore over unsaved edits', async () => {
    renderTab({ hasUnsaved: true });
    await userEvent.click(await screen.findByRole('button', { name: 'Compare version 8' }));
    expect(await screen.findByRole('button', { name: 'Restore version 8' })).toBeDisabled();
    expect(screen.getByText(/Save or reset your unsaved changes/)).toBeInTheDocument();
  });

  it('says when a version matches the current configuration', async () => {
    api.getConfigVersion.mockResolvedValue(version({ id: 8, ...conf }));
    renderTab();
    await userEvent.click(await screen.findByRole('button', { name: 'Compare version 8' }));
    expect(await screen.findByText('This version matches the current configuration.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Restore version 8' })).not.toBeInTheDocument();
  });

  it('explains an empty history', async () => {
    api.listConfigVersions.mockResolvedValue([]);
    renderTab();
    expect(await screen.findByText(/No configuration changes recorded yet/)).toBeInTheDocument();
  });

  it('shows a change saved since the tab was last open', async () => {
    // The app caches queries for 30 seconds.
    const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 30_000 } } });
    const tab = (
      <QueryClientProvider client={client}>
        <EnvConfigHistoryTab env="prod" hasUnsaved={false} onRestored={vi.fn()} />
      </QueryClientProvider>
    );
    const first = render(tab);
    await userEvent.click(await screen.findByRole('button', { name: 'Compare version 8' }));
    await screen.findByText('{"new":1}');
    first.unmount();

    api.listConfigVersions.mockResolvedValue([version({ id: 10, username: 'eve', changed: 'packs' }), version({ id: 8, changed: 'schedule' })]);
    api.getEnvironmentConfig.mockResolvedValue({ ...conf, schedule: '{"newer":1}' });
    render(tab);
    expect(await screen.findByText(/eve/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Compare version 8' }));
    expect(await screen.findByText('{"newer":1}')).toBeInTheDocument();
  });

  it('keeps the dialog open with the error when a restore fails', async () => {
    api.restoreConfigVersion.mockRejectedValue(new Error('boom'));
    const onRestored = renderTab();
    await userEvent.click(await screen.findByRole('button', { name: 'Compare version 8' }));
    await userEvent.click(await screen.findByRole('button', { name: 'Restore version 8' }));
    await userEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Restore' }));
    expect(await within(screen.getByRole('dialog')).findByRole('alert')).toHaveTextContent('boom');
    expect(onRestored).not.toHaveBeenCalled();
  });
});
