import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AutoArchiveSetting } from './AutoArchiveSetting';

const { get, set } = vi.hoisted(() => ({ get: vi.fn(), set: vi.fn() }));
vi.mock('$/api/environments', () => ({ getAutoArchive: get, setAutoArchive: set }));

let saved = { days: 0, stale_nodes: 0, paused: false };

function show() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <AutoArchiveSetting env="dev" />
    </QueryClientProvider>,
  );
}

const toggle = () => screen.findByRole('checkbox', { name: 'Archive nodes that stop checking in' });
const days = () => screen.getByRole('spinbutton', { name: 'Days without a check-in' });
const save = () => screen.getByRole('button', { name: 'Save auto-archive' });

describe('AutoArchiveSetting', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    saved = { days: 0, stale_nodes: 0, paused: false };
    get.mockImplementation(async (_env: string, preview?: number) =>
      preview ? { days: preview, stale_nodes: preview < 60 ? 12 : 1, paused: false } : saved);
    set.mockImplementation(async (_env: string, d: number) => (saved = { days: d, stale_nodes: d ? 12 : 0, paused: false }));
  });

  it('is off by default and says how many nodes a policy archives before saving it', async () => {
    const user = userEvent.setup();
    show();
    expect(await toggle()).not.toBeChecked();
    expect(days()).toBeDisabled();
    expect(save()).toBeDisabled();

    await user.click(await toggle());
    expect(await screen.findByText('Saving this archives 1 node within the hour.')).toBeInTheDocument();
    await user.clear(days());
    await user.type(days(), '30');
    expect(await screen.findByText('Saving this archives 12 nodes within the hour.')).toBeInTheDocument();
    expect(set).not.toHaveBeenCalled();

    await user.click(save());
    await waitFor(() => expect(set).toHaveBeenCalledWith('dev', 30));
    expect(await screen.findByText('12 nodes will be archived within the hour.')).toBeInTheDocument();
    expect(save()).toBeDisabled();
  });

  it('does not save before the number of nodes is known', async () => {
    const user = userEvent.setup();
    get.mockImplementation((_env: string, preview?: number) =>
      preview ? Promise.reject(new Error('Preview unavailable')) : Promise.resolve(saved));
    show();
    await user.click(await toggle());
    expect(await screen.findByText('Preview unavailable')).toBeInTheDocument();
    expect(save()).toBeDisabled();
  });

  it('rejects days outside the range', async () => {
    const user = userEvent.setup();
    show();
    await user.click(await toggle());
    for (const value of ['', '6', '3651', '7.5']) {
      await user.clear(days());
      if (value) await user.type(days(), value);
      expect(save()).toBeDisabled();
    }
  });

  it('turns off without a preview', async () => {
    const user = userEvent.setup();
    saved = { days: 90, stale_nodes: 0, paused: false };
    show();
    expect(await toggle()).toBeChecked();
    expect(days()).toHaveValue(90);
    expect(screen.getByText('No nodes are due.')).toBeInTheDocument();
    await user.click(await toggle());
    await user.click(save());
    await waitFor(() => expect(set).toHaveBeenCalledWith('dev', 0));
  });

  it('says when archiving is paused', async () => {
    saved = { days: 90, stale_nodes: 4, paused: true };
    show();
    expect(await screen.findByText('Paused: 4 nodes are due, but no node of this environment checked in during the last day.')).toBeInTheDocument();
  });
});
