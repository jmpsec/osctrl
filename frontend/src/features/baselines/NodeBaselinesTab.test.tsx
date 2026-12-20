import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  createMemoryHistory, createRootRoute, createRoute, createRouter, Outlet, RouterProvider,
} from '@tanstack/react-router';
import type { NodeDrift } from '$/api/baselines';
import { NodeBaselinesTab } from './NodeBaselinesTab';

const mockDrift = vi.fn<(env: string, uuid: string) => Promise<NodeDrift>>();
vi.mock('$/api/baselines', async () => {
  const actual = await vi.importActual<typeof import('$/api/baselines')>('$/api/baselines');
  return { ...actual, getNodeDrift: (env: string, uuid: string) => mockDrift(env, uuid) };
});

function renderTab() {
  const rootRoute = createRootRoute({ component: Outlet });
  const nodeRoute = createRoute({
    getParentRoute: () => rootRoute, path: '/_app/env/$env/nodes/$uuid',
    component: () => <NodeBaselinesTab env="dev" uuid="NODE-1" />,
  });
  const baselinesRoute = createRoute({ getParentRoute: () => rootRoute, path: '/_app/env/$env/baselines', component: () => null });
  const router = createRouter({
    routeTree: rootRoute.addChildren([nodeRoute, baselinesRoute]),
    history: createMemoryHistory({ initialEntries: ['/_app/env/dev/nodes/NODE-1'] }),
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

describe('NodeBaselinesTab', () => {
  beforeEach(() => vi.clearAllMocks());

  it('shows each baseline with its status and differences', async () => {
    mockDrift.mockResolvedValue({
      status: 'drifted',
      baselines: [
        { baseline_id: 4, baseline_name: 'gpu-drivers', node_id: 1, uuid: 'NODE-1', hostname: 'h', status: 'drifted',
          differences: [{ column: 'driver', found: '550.54', expected: ['560.35.*'] }] },
        { baseline_id: 5, baseline_name: 'kernels', node_id: 1, uuid: 'NODE-1', hostname: 'h', status: 'unknown', reason: 'stale' },
      ],
    });
    renderTab();
    expect(await screen.findByText('driver 550.54 (expected 560.35.*)')).toBeInTheDocument();
    expect(mockDrift).toHaveBeenCalledWith('dev', 'NODE-1');
    expect(screen.getByRole('link', { name: 'gpu-drivers' })).toHaveAttribute('href', '/_app/env/dev/baselines?baseline=4');
    // unknown is never shown in the healthy color
    const unknownRow = screen.getByText('kernels').closest('tr')!;
    expect(unknownRow.querySelector('.text-\\[color\\:var\\(--success\\)\\]')).toBeNull();
  });

  it('says when no baseline applies', async () => {
    mockDrift.mockResolvedValue({ status: 'none', baselines: [] });
    renderTab();
    expect(await screen.findByText('No baseline applies to this node')).toBeInTheDocument();
  });
});
