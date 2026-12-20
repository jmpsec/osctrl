import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  createMemoryHistory, createRootRoute, createRoute, createRouter, Outlet, RouterProvider,
} from '@tanstack/react-router';
import { ApiError } from '$/api/client';
import type { Baseline, BaselineEvidence, BaselineRequest } from '$/api/baselines';
import { BaselineFormModal } from './BaselineFormModal';

const mockCreate = vi.fn<(env: string, body: BaselineRequest) => Promise<Baseline>>();
const mockUpdate = vi.fn<(env: string, id: number, body: BaselineRequest) => Promise<Baseline>>();
const mockEvidence = vi.fn<(env: string, uuid: string, category: string) => Promise<BaselineEvidence>>();

vi.mock('$/api/baselines', async () => {
  const actual = await vi.importActual<typeof import('$/api/baselines')>('$/api/baselines');
  return {
    ...actual,
    createBaseline: (env: string, body: BaselineRequest) => mockCreate(env, body),
    updateBaseline: (env: string, id: number, body: BaselineRequest) => mockUpdate(env, id, body),
    getNodeBaselineEvidence: (env: string, uuid: string, category: string) => mockEvidence(env, uuid, category),
  };
});
vi.mock('$/api/tags', () => ({ listEnvTags: () => Promise.resolve([{ id: 4, name: 'gpu-nodes' }]) }));

const existing: Baseline = {
  id: 3, name: 'gpu', environment_id: 1, tag_id: 4, category: 'gpu', query: 'osctrl:baseline:gpu',
  expected: { driver: ['560.35.*'] }, max_age_minutes: 60, enabled: true, revision: 2, created_by: 'alice',
  created_at: '', updated_at: '', collection: 'ok', counts: { baseline: 0, drifted: 0, unknown: 0 },
};

function renderForm(baseline: Baseline | null = null) {
  const onClose = vi.fn();
  const rootRoute = createRootRoute({ component: Outlet });
  const pageRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: '/_app/env/$env/baselines',
    component: () => <BaselineFormModal env="dev" baseline={baseline} onClose={onClose} />,
  });
  const configRoute = createRoute({ getParentRoute: () => rootRoute, path: '/_app/env/$env/config', component: () => null });
  const router = createRouter({
    routeTree: rootRoute.addChildren([pageRoute, configRoute]),
    history: createMemoryHistory({ initialEntries: ['/_app/env/dev/baselines'] }),
  });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { onClose };
}

describe('BaselineFormModal', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockCreate.mockResolvedValue(existing);
    mockUpdate.mockResolvedValue(existing);
  });

  it('creates a baseline from the form', async () => {
    const user = userEvent.setup();
    const { onClose } = renderForm();
    await user.type(await screen.findByLabelText('Name'), 'gpu');
    await user.type(screen.getByLabelText('Category'), 'gpu');
    await user.type(screen.getByLabelText('Column 1'), 'driver');
    await user.type(screen.getByLabelText('Allowed values for column 1'), '560.35.*');
    await user.click(screen.getByRole('button', { name: 'Create baseline' }));
    await waitFor(() =>
      expect(mockCreate).toHaveBeenCalledWith('dev', {
        name: 'gpu', tag_id: 0, category: 'gpu', expected: { driver: ['560.35.*'] }, max_age_minutes: 1440,
      }),
    );
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });

  it('edits keep the id and send enabled', async () => {
    const user = userEvent.setup();
    renderForm(existing);
    await user.click(await screen.findByRole('button', { name: 'Save changes' }));
    await waitFor(() =>
      expect(mockUpdate).toHaveBeenCalledWith('dev', 3, {
        name: 'gpu', tag_id: 4, category: 'gpu', expected: { driver: ['560.35.*'] }, max_age_minutes: 60, enabled: true,
      }),
    );
  });

  it('fills expected values from a node', async () => {
    const user = userEvent.setup();
    mockEvidence.mockResolvedValue({
      category: 'gpu', collected_at: null, received_at: '', oversized: false,
      rows: [{ driver: '560.35.03', cuda: '12.4' }, { driver: '560.35.03', cuda: '12.5' }],
    });
    renderForm();
    await user.type(await screen.findByLabelText('Category'), 'gpu');
    await user.type(screen.getByLabelText('Node UUID'), 'NODE-1');
    await user.click(screen.getByRole('button', { name: 'Fill' }));
    await waitFor(() => expect(screen.getByLabelText('Column 1')).toHaveValue('driver'));
    expect(mockEvidence).toHaveBeenCalledWith('dev', 'NODE-1', 'gpu');
    expect(screen.getByLabelText('Column 2')).toHaveValue('cuda');
    expect(screen.getByLabelText('Allowed values for column 2')).toHaveValue('12.4\n12.5');
  });

  it('explains a missing node result', async () => {
    const user = userEvent.setup();
    mockEvidence.mockRejectedValue(new ApiError('not found', 404));
    renderForm();
    await user.type(await screen.findByLabelText('Category'), 'gpu');
    await user.type(screen.getByLabelText('Node UUID'), 'NODE-1');
    await user.click(screen.getByRole('button', { name: 'Fill' }));
    expect(await screen.findByText(/The query has to run on that node once/)).toBeInTheDocument();
  });

  it("shows the server's validation error", async () => {
    const user = userEvent.setup();
    mockCreate.mockRejectedValue(new ApiError('column "x" needs at least one nonempty value', 400));
    const { onClose } = renderForm();
    await user.type(await screen.findByLabelText('Name'), 'gpu');
    await user.type(screen.getByLabelText('Category'), 'gpu');
    await user.type(screen.getByLabelText('Column 1'), 'x');
    await user.click(screen.getByRole('button', { name: 'Create baseline' }));
    expect(await screen.findByText('column "x" needs at least one nonempty value')).toBeInTheDocument();
    expect(onClose).not.toHaveBeenCalled();
  });
});
