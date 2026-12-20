import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  createMemoryHistory, createRootRoute, createRoute, createRouter, Outlet, RouterProvider,
} from '@tanstack/react-router';
import type { Baseline, BaselineNodesPage } from '$/api/baselines';
import { BaselinesPage } from './BaselinesPage';
import { baselinesSearchSchema } from './search';

const mockList = vi.fn<(env: string) => Promise<Baseline[]>>();
const mockNodes = vi.fn<(env: string, id: number, p: unknown) => Promise<BaselineNodesPage>>();
const mockDelete = vi.fn<(env: string, id: number) => Promise<void>>();
const mockFeatures = vi.fn<() => Promise<unknown>>();
const mockGetMe = vi.fn<() => Promise<unknown>>();

vi.mock('$/api/baselines', async () => {
  const actual = await vi.importActual<typeof import('$/api/baselines')>('$/api/baselines');
  return {
    ...actual,
    listBaselines: (env: string) => mockList(env),
    listBaselineNodes: (env: string, id: number, p: unknown) => mockNodes(env, id, p),
    deleteBaseline: (env: string, id: number) => mockDelete(env, id),
  };
});
vi.mock('$/api/features', () => ({ getFeatures: () => mockFeatures() }));
vi.mock('$/api/users', () => ({ getMe: () => mockGetMe() }));
vi.mock('$/api/environments', () => ({
  listEnvironments: () => Promise.resolve([{ id: 1, uuid: 'env-uuid', name: 'dev' }]),
}));
vi.mock('$/api/tags', () => ({
  listEnvTags: () => Promise.resolve([{ id: 4, name: 'gpu-nodes' }]),
}));

function baseline(o: Partial<Baseline> = {}): Baseline {
  return {
    id: 1, name: 'gpu-drivers', environment_id: 1, tag_id: 0, category: 'gpu', query: 'osctrl:baseline:gpu',
    expected: { driver: ['560.35.*'] }, max_age_minutes: 1440, enabled: true, revision: 1, created_by: 'alice',
    created_at: '2026-12-01T00:00:00Z', updated_at: '2026-12-01T00:00:00Z', collection: 'ok',
    counts: { baseline: 7, drifted: 2, unknown: 1 }, ...o,
  };
}

const access = (perm: Record<string, unknown>) => ({
  username: 'u', admin: false, read_only_admin: false, env_manager: false, permissions: { 'env-uuid': perm },
});
const ADMIN = access({ user: true, query: true, carve: true, admin: true });
const READER = access({ user: true, query: true, carve: false, admin: false, query_tier: 'standard' });
const VIEWER = access({ user: true, query: false, carve: false, admin: false });

function renderPage(search = '') {
  const rootRoute = createRootRoute({ component: Outlet });
  const appRoute = createRoute({ getParentRoute: () => rootRoute, path: '/_app', component: Outlet });
  const envRoute = createRoute({ getParentRoute: () => appRoute, path: 'env/$env', component: Outlet });
  const pageRoute = createRoute({
    getParentRoute: () => envRoute, path: 'baselines', validateSearch: baselinesSearchSchema, component: BaselinesPage,
  });
  const nodeRoute = createRoute({ getParentRoute: () => envRoute, path: 'nodes/$uuid', component: () => <div>node page</div> });
  const configRoute = createRoute({ getParentRoute: () => envRoute, path: 'config', component: () => <div>config page</div> });
  const router = createRouter({
    routeTree: rootRoute.addChildren([appRoute.addChildren([envRoute.addChildren([pageRoute, nodeRoute, configRoute])])]),
    history: createMemoryHistory({ initialEntries: [`/_app/env/dev/baselines${search}`] }),
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

describe('BaselinesPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockFeatures.mockResolvedValue({ baselines: true });
    mockGetMe.mockResolvedValue(ADMIN);
    mockList.mockResolvedValue([baseline(), baseline({ id: 2, name: 'kernels', tag_id: 4, collection: 'missing' })]);
    mockNodes.mockResolvedValue({ items: [], page: 1, page_size: 50, total_items: 0, total_pages: 0 });
  });
  afterEach(() => vi.unstubAllGlobals());

  it('renders baselines with counts and the collection warning', async () => {
    renderPage();
    expect(await screen.findByText('gpu-drivers')).toBeInTheDocument();
    expect(screen.getByText('kernels')).toBeInTheDocument();
    expect(await screen.findByText('gpu-nodes')).toBeInTheDocument();
    expect(screen.getByText('All nodes')).toBeInTheDocument();
    const warning = screen.getByRole('link', { name: 'Query not in schedule' });
    expect(warning).toHaveAttribute('href', '/_app/env/dev/config');
    expect(screen.getAllByTitle('Drifted')[0]).toHaveTextContent('2');
  });

  it('opens the form for a new or an existing baseline', async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'New baseline' }));
    expect(await screen.findByRole('dialog', { name: 'New baseline' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Cancel' }));
    await user.click(screen.getByRole('button', { name: 'Edit gpu-drivers' }));
    expect(await screen.findByRole('dialog', { name: 'Edit gpu-drivers' })).toBeInTheDocument();
  });

  it('hides admin controls without manage', async () => {
    mockGetMe.mockResolvedValue(READER);
    renderPage();
    await screen.findByText('gpu-drivers');
    expect(screen.queryByRole('button', { name: 'New baseline' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Edit/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Delete/ })).not.toBeInTheDocument();
  });

  it('deletes after confirmation', async () => {
    const user = userEvent.setup();
    mockDelete.mockResolvedValue(undefined);
    vi.stubGlobal('confirm', vi.fn(() => false));
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Delete gpu-drivers' }));
    expect(mockDelete).not.toHaveBeenCalled();
    vi.stubGlobal('confirm', vi.fn(() => true));
    await user.click(screen.getByRole('button', { name: 'Delete gpu-drivers' }));
    await waitFor(() => expect(mockDelete).toHaveBeenCalledWith('dev', 1));
  });

  it('shows the nodes of the selected baseline with status filter', async () => {
    mockNodes.mockResolvedValue({
      items: [
        { node_id: 1, uuid: 'NODE-1', hostname: 'gpu-node-29', status: 'drifted',
          differences: [{ column: 'driver', found: '550.54', expected: ['560.35.*'] }],
          drifted_since: new Date(Date.now() - 3_600_000).toISOString() },
        { node_id: 2, uuid: 'NODE-2', hostname: 'gpu-node-30', status: 'unknown', reason: 'stale' },
      ],
      page: 1, page_size: 50, total_items: 2, total_pages: 1,
    });
    renderPage('?baseline=1&status=drifted');
    expect(await screen.findByText('driver 550.54 (expected 560.35.*)')).toBeInTheDocument();
    expect(mockNodes).toHaveBeenCalledWith('dev', 1, { status: 'drifted', page: 1, page_size: 50 });
    expect(screen.getByRole('link', { name: 'gpu-node-29' })).toHaveAttribute('href', '/_app/env/dev/nodes/NODE-1');
    // unknown is never shown in the healthy color
    const unknownRow = screen.getByText('gpu-node-30').closest('tr')!;
    expect(unknownRow.querySelector('.text-\\[color\\:var\\(--success\\)\\]')).toBeNull();
    expect(within(unknownRow).getByText('stale')).toBeInTheDocument();
  });

  it('renders a disabled state when the feature is off', async () => {
    mockFeatures.mockResolvedValue({ baselines: false });
    renderPage();
    expect(await screen.findByText('Baselines are not enabled')).toBeInTheDocument();
    expect(mockList).not.toHaveBeenCalled();
  });

  it('explains that node data access is needed', async () => {
    mockGetMe.mockResolvedValue(VIEWER);
    renderPage();
    expect(await screen.findByText(/need query or carve access/)).toBeInTheDocument();
    expect(mockList).not.toHaveBeenCalled();
  });
});
