import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { NodeViews } from './NodeViews';
import type { NodeView, NodeViewFilters } from '$/api/nodes';

const api = vi.hoisted(() => ({ list: vi.fn(), save: vi.fn(), remove: vi.fn() }));
vi.mock('$/api/nodes', () => ({ listNodeViews: api.list, saveNodeView: api.save, deleteNodeView: api.remove }));

const view = (id: number, name: string, shared: boolean, filters: NodeViewFilters): NodeView => ({
  id, name, shared, creator: 'alice', filters, updated_at: '2026-12-27T00:00:00Z',
});
let views: NodeView[];
const onApply = vi.fn();

function show(filters: NodeViewFilters = {}, canShare = false) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const ui = (f: NodeViewFilters) => (
    <QueryClientProvider client={client}>
      <NodeViews env="dev" filters={f} canShare={canShare} onApply={onApply} />
    </QueryClientProvider>
  );
  const { rerender } = render(ui(filters));
  return (f: NodeViewFilters) => rerender(ui(f));
}

const picker = () => screen.getByRole('combobox', { name: 'Saved view' });
const option = (name: string) => screen.findByRole('option', { name });

describe('NodeViews', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    views = [view(1, 'Stale', true, { status: 'inactive' }), view(2, 'Web', false, { q: 'web', sort: 'hostname', dir: 'asc' })];
    api.list.mockImplementation(async () => views);
    api.save.mockImplementation(async (_env: string, v: NodeView) => {
      const saved = { ...view(3, v.name, v.shared, v.filters) };
      views = [...views, saved];
      return saved;
    });
    api.remove.mockResolvedValue({ message: 'view deleted' });
  });
  afterEach(() => vi.restoreAllMocks());

  it('applies the chosen view, and none', async () => {
    const user = userEvent.setup();
    const rerender = show();
    await option('Web');
    expect(within(screen.getByRole('group', { name: 'Shared' })).getByRole('option', { name: 'Stale' })).toBeInTheDocument();
    await user.selectOptions(picker(), 'Web');
    expect(onApply).toHaveBeenLastCalledWith({ q: 'web', sort: 'hostname', dir: 'asc' });
    rerender({ q: 'web', sort: 'hostname', dir: 'asc' });
    expect(picker()).toHaveDisplayValue('Web');
    await user.selectOptions(picker(), 'No view');
    expect(onApply).toHaveBeenLastCalledWith({});
  });

  it('shows a view as chosen only while the filters match it, defaults included', async () => {
    const rerender = show({ status: 'inactive', sort: 'lastseen', dir: 'desc', page_size: 50 });
    await option('Stale');
    expect(picker()).toHaveDisplayValue('Stale');
    rerender({ status: 'inactive', q: 'db' });
    expect(picker()).toHaveDisplayValue('No view');
  });

  it('saves the current filters as a private view', async () => {
    const user = userEvent.setup();
    show({ q: 'db', platform: 'linux' });
    await option('Web');
    await user.click(screen.getByRole('button', { name: 'Save view' }));
    const dialog = screen.getByRole('dialog', { name: 'Save view' });
    expect(within(dialog).queryByRole('checkbox')).not.toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Databases');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith('dev', { name: 'Databases', shared: false, filters: { q: 'db', platform: 'linux' } }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(() => expect(picker()).toHaveDisplayValue('Databases'));
  });

  it('lets an environment admin update a shared view, and says it replaces it', async () => {
    const user = userEvent.setup();
    const rerender = show({}, true);
    await option('Stale');
    await user.selectOptions(picker(), 'Stale');
    rerender({ status: 'inactive', platform: 'linux' });
    await user.click(screen.getByRole('button', { name: 'Save view' }));
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveValue('Stale');
    const share = screen.getByRole('checkbox', { name: 'Share with everyone who can see this environment' });
    expect(share).toBeChecked();
    expect(screen.getByText('This replaces the shared view with that name.')).toBeInTheDocument();
    await user.click(share);
    expect(screen.queryByText(/^This replaces/)).not.toBeInTheDocument();
    await user.click(share);
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.save).toHaveBeenCalledWith('dev', { name: 'Stale', shared: true, filters: { status: 'inactive', platform: 'linux' } }));
  });

  it('keeps the dialog open with the reason when saving fails', async () => {
    const user = userEvent.setup();
    api.save.mockRejectedValue(new Error('invalid view: there are already 100 views'));
    show();
    await user.click(screen.getByRole('button', { name: 'Save view' }));
    await user.type(screen.getByRole('textbox', { name: 'Name' }), 'x{Enter}');
    expect(await screen.findByRole('alert')).toHaveTextContent('already 100 views');
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });

  it('deletes the chosen view after asking, shared ones only for admins', async () => {
    const user = userEvent.setup();
    const ask = vi.spyOn(window, 'confirm').mockReturnValueOnce(false).mockReturnValue(true);
    const rerender = show({ status: 'inactive' });
    await option('Stale');
    expect(screen.queryByRole('button', { name: 'Delete view' })).not.toBeInTheDocument();
    rerender({ q: 'web', sort: 'hostname', dir: 'asc' });
    await user.click(screen.getByRole('button', { name: 'Delete view' }));
    expect(api.remove).not.toHaveBeenCalled();
    await user.click(screen.getByRole('button', { name: 'Delete view' }));
    await waitFor(() => expect(api.remove).toHaveBeenCalledWith('dev', 2));
    expect(ask).toHaveBeenLastCalledWith('Delete the view "Web"?');
  });
});
