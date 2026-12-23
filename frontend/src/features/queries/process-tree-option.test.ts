import { describe, expect, it } from 'vitest';
import { buildProcessTree, initialExpansion } from './process-tree';
import { setLanguageEphemeral } from '$/i18n/i18n';
import { formatLocaleNumber } from '$/i18n/useLocale';
import {
  buildProcessTreeOption,
  isLabelOf,
  MAX_CHART_DEPTH,
  MAX_CHART_NODES,
  type ProcessTreeDatum,
} from './process-tree-option';

const labels = {
  unnamed: 'unnamed', pid: 'PID', parent: 'Parent', path: 'Path', cmdline: 'Command', descendants: 'Below',
};

function build(rows: unknown[], expanded?: Set<number>) {
  const tree = buildProcessTree(rows);
  const built = buildProcessTreeOption({
    tree, expanded: expanded ?? initialExpansion(tree), host: 'web\n1', labels, frame: () => ({ left: 100, top: 700 }),
  });
  const [series] = built.option.series as Array<{ data: ProcessTreeDatum[] }>;
  const { formatter } = built.option.tooltip as { formatter: (params: unknown) => HTMLElement | '' };
  return { ...built, root: series.data[0], tooltip: (data: unknown) => formatter({ data }) };
}

const chain = (length: number) =>
  Array.from({ length }, (_, i) => ({ pid: i + 1, parent: i, name: `p${i + 1}` }));

describe('buildProcessTreeOption', () => {
  it('puts processes under the host and includes only open branches', () => {
    const { root, shown } = build(chain(4), new Set([1]));
    expect(root.name).toBe('web 1');
    expect(shown).toBe(2);
    const [first] = root.children;
    expect(first.name).toBe('p1 (1)');
    expect(first.children[0]).toMatchObject({ pid: 2, name: 'p2 (2) +2', children: [] });
    expect(first.children[0].itemStyle?.color).toBe('var(--signal)');
  });

  it('shortens labels to one safe line but keeps the pid', () => {
    const { root } = build([
      { pid: 1, parent: 0, name: `a\u202e\n${'x'.repeat(60)}` },
      { pid: 2, parent: 0, name: '界'.repeat(30) },
      { pid: 3, parent: 0 },
    ]);
    expect(root.children.map(({ name }) => name)).toEqual([
      `a ${'x'.repeat(22)}… (1)`, `${'界'.repeat(12)}… (2)`, 'unnamed (3)',
    ]);
  });

  it('caps drawn nodes and depth', () => {
    const wide = Array.from({ length: 1000 }, (_, i) => ({ pid: i + 1, parent: 0 }));
    expect(build(wide).shown).toBe(MAX_CHART_NODES);
    const deep = build(chain(5000), new Set(Array.from({ length: 5000 }, (_, i) => i + 1)));
    expect(deep.shown).toBe(MAX_CHART_DEPTH);
  });

  it('gives every row at least its own line', () => {
    const flat = build([1, 2, 3, 4, 5, 6].map((pid) => ({ pid, parent: 0 })));
    expect(flat.height).toBe(6 * 24);
    const nested = build([...chain(1), ...[2, 3, 4, 5, 6].map((pid) => ({ pid, parent: 1 })), { pid: 9, parent: 0 }]);
    expect(nested.height).toBe(7 * 24);
    expect(nested.width).toBeGreaterThan(flat.width);
  });

  it('keeps the tooltip inside the window', () => {
    const { position } = build(chain(1)).option.tooltip as {
      position: (point: number[], ...rest: unknown[]) => number[];
    };
    const at = (x: number, y: number) => {
      const [left, top] = position([x, y], null, null, null, { contentSize: [320, 200] });
      return [left + 100, top + 700];
    };
    expect(at(50, -600)).toEqual([162, 112]);
    expect(at(5000, 5000)).toEqual([window.innerWidth - 332, window.innerHeight - 212]);
  });

  it('shows full details in the tooltip as text', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const { tooltip, root } = build([
      { pid: 7, parent: 0, name: evil, path: '/bin/evil', cmdline: `run ${evil}` },
      { pid: 8, parent: '', name: 'bare' },
    ]);
    const node = tooltip(root.children[0]) as HTMLElement;
    expect(node.querySelector('img')).toBeNull();
    expect(node.firstChild!.textContent).toBe(evil);
    expect(Array.from(node.querySelectorAll('dt, dd'), (part) => part.textContent)).toEqual([
      'PID', '7', 'Parent', '0', 'Path', '/bin/evil', 'Command', `run ${evil}`,
    ]);
    const bare = tooltip(root.children[1]) as HTMLElement;
    expect(Array.from(bare.querySelectorAll('dt'), (part) => part.textContent)).toEqual(['PID']);
    expect(tooltip(root)).toBe('');
  });
});

describe('isLabelOf', () => {
  it.each(['en', 'fr', 'ru', 'ar'] as const)('finds a closed process with a grouped count in %s', async (language) => {
    await setLanguageEphemeral(language);
    const label = `bash (1) +${formatLocaleNumber(1234)}`;
    await setLanguageEphemeral('en');
    expect(isLabelOf(1, label)).toBe(true);
  });

  it('is not misled by a PID inside a name', () => {
    expect(isLabelOf(12, 'evil (12) +3 (7)')).toBe(false);
    expect(isLabelOf(7, 'evil (12) +3 (7)')).toBe(true);
    expect(isLabelOf(7, 'bash (17)')).toBe(false);
  });
});
