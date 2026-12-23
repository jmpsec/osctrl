import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ProcessHost } from './process-tree';
import ProcessTreeChart from './ProcessTreeChart';
import { LIST_STEP } from './ProcessTreeList';
import { ProcessTreePanel, type ProcessTreePanelProps } from './ProcessTreePanel';
import { buildProcessTree } from './process-tree';

// Echo keys and values, so these tests do not depend on the translations.
vi.mock('react-i18next', async (importOriginal) => {
  const t = (key: string, values?: object) =>
    [key.replace('charts.processTree.', ''), ...Object.values(values ?? {})].join('|');
  return {
    ...(await importOriginal<object>()),
    useTranslation: () => ({ t, i18n: { language: 'en', resolvedLanguage: 'en' } }),
  };
});

const host = (uuid: string, rows: unknown[], olderResults = 0): ProcessHost => ({
  uuid, rows, olderResults, createdAt: '2026-01-01T00:00:00Z',
});
// 1 > 2 > 3 > 4 > 5: the first three start open, so 5 starts hidden.
const CHAIN = [1, 2, 3, 4, 5].map((pid) => ({
  pid: String(pid), parent: String(pid - 1), name: `proc${pid}`, path: `/bin/proc${pid}`, cmdline: `run ${pid}`,
}));

function panel(props: Partial<ProcessTreePanelProps> = {}) {
  return (
    <ProcessTreePanel
      hosts={[host('uuid-a', CHAIN)]}
      hostnames={new Map([['uuid-a', 'alpha'], ['uuid-b', 'beta']])}
      page={1}
      totalPages={1}
      isLoading={false}
      error={null}
      {...props}
    />
  );
}

beforeEach(() => {
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(1200);
  vi.spyOn(HTMLElement.prototype, 'clientHeight', 'get').mockReturnValue(400);
});
afterEach(() => {
  vi.restoreAllMocks();
});

const openList = async () => userEvent.click(screen.getByRole('button', { name: 'list' }));
const pids = () => screen.getAllByRole('treeitem').map((node) => node.dataset.pid);

describe('ProcessTreePanel', () => {
  it('shows loading, error and empty states', () => {
    const { rerender } = render(panel({ isLoading: true }));
    expect(screen.getByRole('status', { name: 'loading' })).toBeInTheDocument();
    rerender(panel({ error: new Error('boom') }));
    expect(screen.getByRole('alert')).toHaveTextContent('loadErrorboom');
    rerender(panel({ hosts: [] }));
    expect(screen.getByText('empty')).toBeInTheDocument();
    expect(screen.queryByText('emptyPage')).not.toBeInTheDocument();
    rerender(panel({ hosts: [], totalPages: 2 }));
    expect(screen.getByText('emptyPage')).toBeInTheDocument();
  });

  it('draws the diagram with a described image', async () => {
    const { container } = render(panel());
    const figure = await screen.findByRole('img', { name: 'chartLabel|alpha|4|5' }, { timeout: 20_000 });
    await waitFor(() => expect(figure).toHaveTextContent('proc4 (4) +1'));
    expect(container.querySelector('svg')).toHaveTextContent('alpha');
  });

  it('starts with the list when a process has too many children to draw, until told otherwise', async () => {
    const rows = [{ pid: 1, parent: 0 }, ...Array.from({ length: 700 }, (_, i) => ({ pid: i + 2, parent: 1 }))];
    render(panel({ hosts: [host('uuid-a', rows)] }));
    expect(screen.getByRole('tree')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'diagram' }));
    expect(screen.queryByRole('tree')).not.toBeInTheDocument();
  });

  it('says what the tree leaves out', () => {
    const rows = [...CHAIN, CHAIN[0], { pid: 'x', parent: '0' }, { pid: 40, parent: 39 }, { pid: 50, parent: 50 }];
    render(panel({ hosts: [host('uuid-a', rows, 2)], page: 2, totalPages: 3 }));
    for (const note of [
      'pageOnly|2|3', 'olderResults|2', 'missingParents|1', 'cycles|1', 'duplicateRows|1', 'skippedRows|1',
    ]) expect(screen.getByText(note)).toBeInTheDocument();
  });

  it('switches hosts, and falls back when the chosen one leaves the page', async () => {
    const a = host('uuid-a', CHAIN);
    const b = host('uuid-b', [{ pid: 9, parent: 0, name: 'other' }]);
    const { rerender } = render(panel({ hosts: [a, b] }));
    await openList();
    await userEvent.selectOptions(screen.getByLabelText('host'), 'beta');
    expect(pids()).toEqual(['9']);
    rerender(panel({ hosts: [a] }));
    expect(pids()).toEqual(['1', '2', '3', '4']);
    expect(screen.queryByLabelText('host')).not.toBeInTheDocument();
    expect(screen.getByText('alpha')).toBeInTheDocument();
  });

  it('expands and collapses all, and keeps the choice across a refresh', async () => {
    const { rerender } = render(panel());
    await openList();
    await userEvent.click(screen.getByRole('button', { name: 'expandAll' }));
    expect(pids()).toEqual(['1', '2', '3', '4', '5']);
    rerender(panel({ hosts: [host('uuid-a', [...CHAIN, { pid: 6, parent: 5 }])] }));
    expect(pids()).toHaveLength(5);
    await userEvent.click(screen.getByRole('button', { name: 'collapseAll' }));
    expect(pids()).toEqual(['1']);
  });

  it('exposes the list as a tree that works from the keyboard', async () => {
    render(panel());
    await openList();
    const tree = screen.getByRole('tree', { name: 'listLabel|alpha' });
    const row = (pid: number) => within(tree).getByText(`proc${pid}`).closest('[role=treeitem]') as HTMLElement;
    expect(row(4)).toHaveAttribute('aria-level', '4');
    expect(row(4)).toHaveAttribute('aria-expanded', 'false');
    expect(row(4)).toHaveTextContent('/bin/proc4 · run 4');
    expect(tree.querySelectorAll('[tabindex="0"]')).toHaveLength(1);

    row(1).focus();
    await userEvent.keyboard('{End}');
    expect(row(4)).toHaveFocus();
    await userEvent.keyboard('{ArrowRight}');
    expect(row(4)).toHaveAttribute('aria-expanded', 'true');
    await userEvent.keyboard('{ArrowRight}');
    expect(row(5)).toHaveFocus();
    expect(row(5)).not.toHaveAttribute('aria-expanded');
    await userEvent.keyboard('{ArrowLeft}');
    expect(row(4)).toHaveFocus();
    await userEvent.keyboard('{Enter}');
    expect(pids()).toHaveLength(4);
    await userEvent.keyboard('{ArrowUp}');
    expect(row(3)).toHaveFocus();
    await userEvent.keyboard('{Home}');
    expect(row(1)).toHaveFocus();
    await userEvent.keyboard(' ');
    expect(pids()).toEqual(['1']);
  });

  it('adds long lists in steps', async () => {
    const rows = Array.from({ length: LIST_STEP + 20 }, (_, i) => ({ pid: i + 1, parent: 0 }));
    render(panel({ hosts: [host('uuid-a', rows)] }));
    fireEvent.click(screen.getByRole('button', { name: 'list' }));
    expect(document.querySelectorAll('[role=treeitem]')).toHaveLength(LIST_STEP);
    expect(screen.getByText('listLimited|500|520')).toBeInTheDocument();
    fireEvent.click(screen.getByText('showMore'));
    expect(document.querySelectorAll('[role=treeitem]')).toHaveLength(LIST_STEP + 20);
    expect(screen.queryByText('showMore')).not.toBeInTheDocument();
  });
});

describe('ProcessTreeChart', () => {
  const chart = (expanded: number[], onToggle = vi.fn(), rows: unknown[] = CHAIN) => (
    <ProcessTreeChart tree={buildProcessTree(rows)} expanded={new Set(expanded)} host="alpha" onToggle={onToggle} />
  );
  const label = (container: HTMLElement, text: string) =>
    Array.from(container.querySelectorAll('svg text')).find((node) => node.textContent === text);

  it('removes labels and branches when a process closes', async () => {
    const { container, rerender } = render(chart([1, 2]));
    const branches = () => container.querySelectorAll('svg path[stroke="var(--border-strong)"]').length;
    expect(label(container, 'proc3 (3) +2')).toBeDefined();
    expect(branches()).toBe(3);
    rerender(chart([]));
    await waitFor(() => expect(label(container, 'proc3 (3) +2')).toBeUndefined());
    expect(label(container, 'proc1 (1) +4')).toBeDefined();
    expect(branches()).toBe(1);
  });

  it('toggles a process with children when clicked, but not a leaf or the host', () => {
    const onToggle = vi.fn();
    const { container } = render(chart([1, 2, 3, 4], onToggle));
    const click = (text: string) => {
      // The chart hit-tests by position, so click where the label is drawn.
      const [x, y] = label(container, text)!.getAttribute('transform')!.match(/-?[\d.]+/g)!.map(Number);
      const target = container.querySelector('svg')!.parentElement!;
      for (const type of ['mousemove', 'mousedown', 'mouseup', 'click']) {
        const event = new MouseEvent(type, { bubbles: true });
        Object.defineProperties(event, { offsetX: { value: x + 5 }, offsetY: { value: y }, zrX: { value: x + 5, writable: true }, zrY: { value: y, writable: true } });
        target.dispatchEvent(event);
      }
    };
    click('proc5 (5)');
    click('alpha');
    expect(onToggle).not.toHaveBeenCalled();
    click('proc2 (2)');
    expect(onToggle).toHaveBeenCalledExactlyOnceWith(2);
  });

  it('says when the diagram is cut short', () => {
    const rows = Array.from({ length: 450 }, (_, i) => ({ pid: i + 1, parent: 0 }));
    render(chart([], vi.fn(), rows));
    expect(screen.getByText('chartLimited|400|450')).toBeInTheDocument();
  });
});
