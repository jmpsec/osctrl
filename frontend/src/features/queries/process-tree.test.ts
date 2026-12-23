import { describe, expect, it } from 'vitest';
import type { QueryResultItem } from '$/api/types';
import {
  buildProcessTree,
  collectProcessHosts,
  initialExpansion,
  visibleProcesses,
  type ProcessNode,
} from './process-tree';

const row = (pid: unknown, parent: unknown, extra: object = {}) => ({ pid, parent, ...extra });

/** Nested pids, e.g. [1, [[2, []]]]. */
type Shape = [number, Shape[]];
const shape = ({ pid, children }: ProcessNode): Shape => [pid, children.map(shape)];

function item(id: number, uuid: string, data: unknown, createdAt = '2026-01-01T00:00:00Z'): QueryResultItem {
  return {
    id,
    uuid,
    created_at: createdAt,
    environment: 'dev',
    name: 'q',
    status: 0,
    data: typeof data === 'string' ? data : JSON.stringify(data),
  };
}

describe('buildProcessTree', () => {
  it('links string and number pids, orders by pid and counts descendants', () => {
    const tree = buildProcessTree([
      row('30', 2, { name: 'sh', path: '/bin/sh', cmdline: 'sh -c x' }),
      row(10, '1'),
      row(' 2 ', 1),
      row('1', '0', { name: 'init' }),
    ]);
    expect(tree.roots.map(shape)).toEqual([[1, [[2, [[30, []]]], [10, []]]]]);
    expect(tree.roots[0]).toMatchObject({ rootReason: 'top', depth: 0, descendants: 3 });
    expect(tree.byPid.get(30)).toMatchObject({
      name: 'sh', path: '/bin/sh', cmdline: 'sh -c x', depth: 2, rootReason: null,
    });
    expect(tree).toMatchObject({ skippedRows: 0, duplicateRows: 0, missingParents: 0, cycles: 0 });
  });

  it('keeps processes whose parent is absent or unusable, and says so', () => {
    const tree = buildProcessTree([row(5, 99), row(6, 5), row(7, ''), row(8, -1), row(9, null)]);
    expect(tree.roots.map(shape)).toEqual([[5, [[6, []]]], [7, []], [8, []], [9, []]]);
    expect(tree.missingParents).toBe(4);
    expect(tree.byPid.get(5)).toMatchObject({ parentPid: 99, rootReason: 'missing-parent' });
    expect(tree.byPid.get(7)!.parentPid).toBeNull();
  });

  it('treats pid 0 as a normal top-level process, even as its own parent', () => {
    const tree = buildProcessTree([row('0', '0'), row('1', '0'), row('4', '0')]);
    expect(tree.roots.map(shape)).toEqual([[0, [[1, []], [4, []]]]]);
    expect(tree).toMatchObject({ cycles: 0, missingParents: 0 });
  });

  it('cuts self-parents and loops while keeping every process once', () => {
    const tree = buildProcessTree([
      row(3, 3), row(4, 3), // self-parent with a child
      row(12, 10), row(10, 11), row(11, 12), // three-way loop
      row(13, 12), // hangs off the loop
      row(20, 21), row(21, 20), // two-way loop
    ]);
    expect(tree.roots.map(shape)).toEqual([
      [3, [[4, []]]],
      [10, [[12, [[11, []], [13, []]]]]],
      [20, [[21, []]]],
    ]);
    expect(tree.cycles).toBe(3);
    expect(tree.roots.every(({ rootReason }) => rootReason === 'cycle')).toBe(true);
    expect(visibleProcesses(tree, new Set(tree.byPid.keys()))).toHaveLength(8);
  });

  it('folds duplicate pids into the first row and fills only its gaps', () => {
    const tree = buildProcessTree([
      row(1, 0),
      row(2, '', { name: 'first' }),
      row('2', 1, { name: 'second', path: '/bin/two' }),
      row(3, 2),
    ]);
    expect(tree.duplicateRows).toBe(1);
    expect(tree.byPid.get(2)).toMatchObject({ name: 'first', path: '/bin/two', parentPid: 1 });
    expect(tree.roots.map(shape)).toEqual([[1, [[2, [[3, []]]]]]]);
  });

  it('skips rows without the columns or a usable pid', () => {
    const bad = [null, 'x', 4, [], {}, { pid: 1 }, { parent: 1 },
      row('', 0), row('-1', 0), row('1.5', 0), row('0x10', 0), row(NaN, 0), row({}, 0),
      row('99999999999999999999', 0)];
    const tree = buildProcessTree([...bad, row(1, 0, { name: { a: 1 }, path: null })]);
    expect(tree.skippedRows).toBe(bad.length);
    expect(tree.roots.map(shape)).toEqual([[1, []]]);
    expect(tree.byPid.get(1)).toMatchObject({ name: '', path: '' });
    expect(buildProcessTree([]).roots).toEqual([]);
  });

  it('handles a 50,000-deep chain, a 50,000-long loop and a wide parent', () => {
    const size = 50_000;
    const chain = buildProcessTree(Array.from({ length: size }, (_, i) => row(size - i, size - i - 1)));
    expect(chain.roots).toHaveLength(1);
    expect(chain.roots[0].descendants).toBe(size - 1);
    expect(chain.byPid.get(size)!.depth).toBe(size - 1);
    expect(visibleProcesses(chain, new Set(chain.byPid.keys()))).toHaveLength(size);

    const loop = buildProcessTree(Array.from({ length: size }, (_, i) => row(i + 1, i || size)));
    expect(loop.cycles).toBe(1);
    expect(loop.roots[0]).toMatchObject({ pid: 1, descendants: size - 1 });

    const wide = buildProcessTree(Array.from({ length: size }, (_, i) => row(i + 1, i && 1)));
    expect(wide.roots[0].children).toHaveLength(size - 1);
    // Reaching them must not depend on an argument-count limit either.
    expect(visibleProcesses(wide, initialExpansion(wide))).toHaveLength(size);
  });
});

describe('initialExpansion', () => {
  it('opens three levels', () => {
    const tree = buildProcessTree([1, 2, 3, 4, 5, 6].map((pid) => row(pid, pid - 1)));
    expect([...initialExpansion(tree)]).toEqual([1, 2, 3]);
  });

  it('leaves a crowded process closed when others fill the view', () => {
    const small = Array.from({ length: 15 }, (_, i) => row(100 + i, 1));
    const crowd = Array.from({ length: 200 }, (_, i) => row(1000 + i, 2));
    const tree = buildProcessTree([row(1, 0), row(2, 0), ...small, ...crowd]);
    expect([...initialExpansion(tree)]).toEqual([1]);
  });

  it('opens a crowded process when nothing else is worth showing', () => {
    const crowd = Array.from({ length: 200 }, (_, i) => row(1000 + i, 1));
    const tree = buildProcessTree([row(0, 0), row(1, 0), ...crowd]);
    expect([...initialExpansion(tree)]).toEqual([0, 1]);
  });
});

describe('collectProcessHosts', () => {
  const result = [row('1', '0')];

  it('keeps hosts apart and ignores results that are not process rows', () => {
    const hosts = collectProcessHosts([
      item(1, 'a', { result }),
      item(2, 'b', { result: [row('1', '0'), row('2', '1')] }),
      item(3, 'c', { result: [{ pid: '1', name: 'no parent column' }] }),
      item(4, 'd', { result: '' }),
      item(5, 'e', 'not json'),
      item(6, 'f', 'null'),
      item(7, 'g', JSON.stringify(JSON.stringify({ result }))),
    ]);
    expect(hosts.map(({ uuid, rows }) => [uuid, rows.length])).toEqual([['a', 1], ['b', 2], ['g', 1]]);
    expect(collectProcessHosts(undefined)).toEqual([]);
  });

  it('uses only the newest result of a host', () => {
    const newest = [row('9', '0')];
    const [host] = collectProcessHosts([
      item(1, 'a', { result }, '2026-01-01T00:00:00Z'),
      item(3, 'a', { result: newest }, '2026-01-02T00:00:00Z'),
      item(4, 'a', { result }, '2026-01-01T12:00:00Z'),
    ]);
    expect(host).toEqual({ uuid: 'a', createdAt: '2026-01-02T00:00:00Z', rows: newest, olderResults: 2 });
  });
});
