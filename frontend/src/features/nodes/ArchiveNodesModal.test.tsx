import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ArchiveNodesModal } from './ArchiveNodesModal';
import type { ArchiveResult } from '$/api/nodes';

const archive = vi.hoisted(() => vi.fn());
vi.mock('$/api/nodes', () => ({ archiveNodes: archive }));

const result = (uuid: string, status: ArchiveResult['status'], active = false): ArchiveResult => ({
  uuid, status, active, hostname: status === 'not_found' ? '' : `host-${uuid}`, last_seen: '2026-01-01T00:00:00Z',
});
const onClose = vi.fn();

function show(uuids: string[]) {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <ArchiveNodesModal env="dev" uuids={uuids} onClose={onClose} />
    </QueryClientProvider>,
  );
}

describe('ArchiveNodesModal', () => {
  beforeEach(() => vi.clearAllMocks());

  it('previews first, warns about active nodes, then archives and closes', async () => {
    const user = userEvent.setup();
    archive.mockResolvedValueOnce([result('A', 'ready', true), result('B', 'ready'), result('C', 'not_found')])
      .mockResolvedValueOnce([result('A', 'archived', true), result('B', 'archived')]);
    show(['A', 'B', 'C']);
    expect(await screen.findByText('host-A')).toBeInTheDocument();
    expect(screen.getByText('1 of them is still active and will enroll again.')).toBeInTheDocument();
    expect(screen.getByText('Not found')).toBeInTheDocument();
    expect(archive).toHaveBeenCalledTimes(1);
    expect(archive).toHaveBeenCalledWith('dev', ['A', 'B', 'C'], true);
    await user.click(screen.getByRole('button', { name: 'Archive 2 nodes' }));
    await waitFor(() => expect(onClose).toHaveBeenCalledWith(true));
    expect(archive).toHaveBeenLastCalledWith('dev', ['A', 'B'], false);
  });

  it('says that a node never checked in, whatever the time zone of the server', async () => {
    archive.mockResolvedValueOnce([
      { ...result('A', 'ready'), last_seen: '0001-01-01T00:00:00Z' },
      { ...result('B', 'ready'), last_seen: '0000-12-31T23:45:16-00:14' },
    ]);
    show(['A', 'B']);
    expect(await screen.findAllByText('Never')).toHaveLength(2);
  });

  it('stays open to show which nodes failed', async () => {
    const user = userEvent.setup();
    archive.mockResolvedValueOnce([result('A', 'ready'), result('B', 'ready')])
      .mockResolvedValueOnce([result('A', 'archived'), result('B', 'failed')]);
    show(['A', 'B']);
    await user.click(await screen.findByRole('button', { name: 'Archive 2 nodes' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('1 of 2 nodes was not archived.');
    expect(screen.getByText('Failed')).toBeInTheDocument();
    expect(screen.getByText('Archived')).toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: /^Archive/ })).not.toBeInTheDocument();
    await user.click(screen.getByText('Done'));
    expect(onClose).toHaveBeenCalledWith(true);
  });

  it('archives nothing when cancelled, or when the preview fails', async () => {
    const user = userEvent.setup();
    archive.mockRejectedValueOnce(new Error('no access'));
    show(['A']);
    expect(await screen.findByRole('alert')).toHaveTextContent('no access');
    expect(screen.queryByRole('button', { name: /^Archive/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onClose).toHaveBeenCalledWith(false);
    expect(archive).toHaveBeenCalledTimes(1);
  });
});
