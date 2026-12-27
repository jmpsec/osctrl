import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createMemoryHistory, createRouter, createRoute, createRootRoute, RouterProvider, Outlet } from '@tanstack/react-router';
import { CarveRunPage } from './CarveRunPage';
import { QueryRunPage } from '$/features/queries/QueryRunPage';
import type { EnvAccess } from '$/api/types';

const mockGetMe = vi.fn();
const mockRunQuery = vi.fn();
vi.mock('$/api/users', () => ({ getMe: () => mockGetMe() as unknown }));
vi.mock('$/api/environments', () => ({ listEnvironments: () => Promise.resolve([{ id: 1, name: 'dev', uuid: 'env-uuid' }]) }));
vi.mock('$/api/samples', () => ({ listCarveSamples: () => Promise.resolve([]), listQuerySamples: () => Promise.resolve([]) }));
vi.mock('$/api/carves', () => ({ runCarve: vi.fn() }));
vi.mock('$/api/queries', () => ({ runQuery: (...args: unknown[]) => mockRunQuery(...args) as unknown }));
vi.mock('$/features/queries/components/TargetingPanel', () => ({ TargetingPanel: () => null }));
vi.mock('$/components/forms/CodeEditor', () => ({
  CodeEditor: ({ value }: { value: string }) => <textarea aria-label="SQL" readOnly value={value} />,
}));

function renderAt(path: string) {
  const root = createRootRoute({ component: Outlet });
  const app = createRoute({ getParentRoute: () => root, path: '/_app', component: Outlet });
  const env = createRoute({ getParentRoute: () => app, path: 'env/$env', component: Outlet });
  const page = (p: string, component: () => React.ReactNode) => createRoute({ getParentRoute: () => env, path: p, component });
  const router = createRouter({
    routeTree: root.addChildren([app.addChildren([env.addChildren([
      page('carves/new', CarveRunPage),
      page('carves/$name', () => <p>carve page</p>),
      page('queries/new', QueryRunPage),
      page('queries/$name', () => <p>query page</p>),
    ])])]),
    history: createMemoryHistory({ initialEntries: [path] }),
  });
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return router;
}

const user = (access: Partial<EnvAccess>) => ({
  username: 'u', admin: false,
  permissions: { 'env-uuid': { user: true, query: false, carve: false, admin: false, ...access } },
});

describe('carving files chosen by a query', () => {
  beforeEach(() => vi.clearAllMocks());

  it('opens the SQL editor with a carve query and lands on the carve', async () => {
    mockGetMe.mockResolvedValue(user({ query_tier: 'standard', carve_tier: 'full' }));
    mockRunQuery.mockResolvedValue({ query_name: 'carve_abc' });
    const router = renderAt('/_app/env/dev/carves/new');

    await userEvent.click(await screen.findByRole('link', { name: /choose files with a query/i }));
    const sql = (await screen.findByLabelText<HTMLTextAreaElement>('SQL')).value;
    expect(sql).toMatch(/FROM carves\s+WHERE carve = 1 AND path IN/);

    await userEvent.click(screen.getByRole('button', { name: /run query/i }));
    expect(await screen.findByText('carve page')).toBeInTheDocument();
    expect(mockRunQuery).toHaveBeenCalledWith('dev', expect.objectContaining({ query: sql }));
    expect(router.state.location.pathname).toBe('/_app/env/dev/carves/carve_abc');
  });

  it('still opens the query page for other SQL', async () => {
    mockGetMe.mockResolvedValue(user({ query_tier: 'standard' }));
    mockRunQuery.mockResolvedValue({ query_name: 'query_abc' });
    renderAt('/_app/env/dev/queries/new?sql=SELECT%201');
    await userEvent.click(await screen.findByRole('button', { name: /run query/i }));
    expect(await screen.findByText('query page')).toBeInTheDocument();
  });

  it.each<[string, Partial<EnvAccess>]>([
    ['without full carve access', { query_tier: 'full', carve_tier: 'standard' }],
    ['without query access', { query_tier: 'none', carve_tier: 'full' }],
  ])('is not offered %s', async (_name, access) => {
    mockGetMe.mockResolvedValue(user(access));
    renderAt('/_app/env/dev/carves/new');
    await screen.findByLabelText('File path to carve');
    await vi.waitFor(() => expect(mockGetMe).toHaveBeenCalled());
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole('link', { name: /choose files with a query/i })).not.toBeInTheDocument();
  });
});
