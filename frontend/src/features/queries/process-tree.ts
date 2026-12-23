import type { QueryResultItem } from '$/api/types';

/** Where a process sits at the top level, when its parent cannot be drawn. */
export type RootReason = 'top' | 'missing-parent' | 'cycle';

export interface ProcessNode {
  pid: number;
  /** The reported parent pid, or null when it was empty or unusable. */
  parentPid: number | null;
  name: string;
  path: string;
  cmdline: string;
  parent: ProcessNode | null;
  /** Ordered by pid. */
  children: ProcessNode[];
  /** 0 for a root. */
  depth: number;
  descendants: number;
  /** Null when the process has a parent in the tree. */
  rootReason: RootReason | null;
}

export interface ProcessTree {
  roots: ProcessNode[];
  byPid: Map<number, ProcessNode>;
  /** Rows with no usable pid, or without the pid and parent columns. */
  skippedRows: number;
  /** Rows that repeated an earlier pid and were folded into it. */
  duplicateRows: number;
  missingParents: number;
  /** Parent loops that had to be cut, including non-zero self-parents. */
  cycles: number;
}

export interface ProcessHost {
  uuid: string;
  /** When the result used for the tree was stored. */
  createdAt: string;
  rows: unknown[];
  /** Other process results from this host that the tree leaves out. */
  olderResults: number;
}

type Row = Record<string, unknown>;

function isProcessRow(row: unknown): row is Row {
  return typeof row === 'object' && row !== null && 'pid' in row && 'parent' in row;
}

/** osquery sends numbers as strings; other writers may send real numbers. */
function parsePid(value: unknown): number | null {
  const text = typeof value === 'number' ? String(value) : value;
  if (typeof text !== 'string' || !/^\d+$/.test(text.trim())) return null;
  const pid = Number(text.trim());
  return Number.isSafeInteger(pid) ? pid : null;
}

function text(value: unknown): string {
  return typeof value === 'string' || typeof value === 'number' ? String(value) : '';
}

function parseRows(data: string): unknown[] {
  try {
    let parsed: unknown = JSON.parse(data);
    // Older rows are double-encoded.
    if (typeof parsed === 'string') parsed = JSON.parse(parsed);
    const result = (parsed as { result?: unknown } | null)?.result;
    return Array.isArray(result) ? result : [];
  } catch {
    return [];
  }
}

/**
 * Finds the hosts whose loaded results have pid and parent columns.
 *
 * Each result item is one node's whole answer. Only the newest one per host is
 * kept: pids are reused, so mixing two answers could link unrelated processes.
 */
export function collectProcessHosts(items: QueryResultItem[] | undefined): ProcessHost[] {
  const latest = new Map<string, { item: QueryResultItem; rows: unknown[]; count: number }>();
  for (const item of items ?? []) {
    const rows = parseRows(item.data);
    if (!rows.some(isProcessRow)) continue;
    const known = latest.get(item.uuid);
    if (!known) {
      latest.set(item.uuid, { item, rows, count: 1 });
      continue;
    }
    known.count += 1;
    const age = Date.parse(item.created_at) - Date.parse(known.item.created_at);
    if (age > 0 || (!(age < 0) && item.id > known.item.id)) {
      known.item = item;
      known.rows = rows;
    }
  }
  return Array.from(latest.values(), ({ item, rows, count }) => ({
    uuid: item.uuid,
    createdAt: item.created_at,
    rows,
    olderResults: count - 1,
  }));
}

/**
 * Links one host's rows into parent/child trees. Every usable pid appears
 * exactly once. Nothing here recurses, so a very deep chain is safe.
 */
export function buildProcessTree(rows: readonly unknown[]): ProcessTree {
  const byPid = new Map<number, ProcessNode>();
  let skippedRows = 0;
  let duplicateRows = 0;

  for (const row of rows) {
    const pid = isProcessRow(row) ? parsePid(row.pid) : null;
    if (!isProcessRow(row) || pid === null) {
      skippedRows += 1;
      continue;
    }
    const fields = {
      parentPid: parsePid(row.parent),
      name: text(row.name),
      path: text(row.path),
      cmdline: text(row.cmdline),
    };
    const known = byPid.get(pid);
    if (known) {
      // Joins repeat a process once per match. The first row wins; later ones
      // only fill what it lacked.
      duplicateRows += 1;
      known.parentPid ??= fields.parentPid;
      known.name ||= fields.name;
      known.path ||= fields.path;
      known.cmdline ||= fields.cmdline;
      continue;
    }
    byPid.set(pid, {
      pid,
      ...fields,
      parent: null,
      children: [],
      depth: 0,
      descendants: 0,
      rootReason: null,
    });
  }

  const nodes = Array.from(byPid.values()).sort((a, b) => a.pid - b.pid);
  let missingParents = 0;
  let cycles = 0;
  for (const node of nodes) {
    if (node.parentPid === node.pid) {
      // pid 0 is its own parent on some systems; anything else is bad data.
      node.rootReason = node.pid === 0 ? 'top' : 'cycle';
      if (node.pid !== 0) cycles += 1;
      continue;
    }
    node.parent = node.parentPid === null ? null : byPid.get(node.parentPid) ?? null;
    if (node.parent) continue;
    // Parent 0 is the kernel, which is often not a row of its own.
    node.rootReason = node.parentPid === 0 ? 'top' : 'missing-parent';
    if (node.rootReason === 'missing-parent') missingParents += 1;
  }

  // Walk up from each node, once per node overall. Meeting this walk again
  // means a loop; it is cut above its lowest pid.
  const walkOf = new Map<ProcessNode, ProcessNode>();
  for (const start of nodes) {
    let node: ProcessNode | null = start;
    while (node && !walkOf.has(node)) {
      walkOf.set(node, start);
      node = node.parent;
    }
    if (!node || walkOf.get(node) !== start) continue;
    let lowest = node;
    for (let next = node.parent!; next !== node; next = next.parent!) {
      if (next.pid < lowest.pid) lowest = next;
    }
    lowest.parent = null;
    lowest.rootReason = 'cycle';
    cycles += 1;
  }

  const roots: ProcessNode[] = [];
  for (const node of nodes) (node.parent?.children ?? roots).push(node);

  // Parents come before children here, so the reverse sums from the leaves up.
  const order = [...roots];
  for (let i = 0; i < order.length; i += 1) {
    const node = order[i];
    for (const child of node.children) {
      child.depth = node.depth + 1;
      order.push(child);
    }
  }
  for (let i = order.length - 1; i >= 0; i -= 1) {
    const { parent, descendants } = order[i];
    if (parent) parent.descendants += descendants + 1;
  }

  return { roots, byPid, skippedRows, duplicateRows, missingParents, cycles };
}

const INITIAL_DEPTH = 3;
export const INITIAL_ROWS = 60;
const INITIAL_MIN_ROWS = 10;

/**
 * Picks what starts open: up to three levels, skipping any process whose
 * children would push the view past about 60 rows. If that leaves almost
 * nothing, as when one launchd holds everything, the skipped ones are opened.
 */
export function initialExpansion(tree: ProcessTree): Set<number> {
  const expanded = new Set<number>();
  const skipped: ProcessNode[] = [];
  let visible = tree.roots.length;
  const queue = [...tree.roots];
  for (let i = 0; i < queue.length; i += 1) {
    const node = queue[i];
    if (node.children.length === 0 || node.depth >= INITIAL_DEPTH) continue;
    if (visible + node.children.length > INITIAL_ROWS) {
      skipped.push(node);
      continue;
    }
    expanded.add(node.pid);
    visible += node.children.length;
    for (const child of node.children) queue.push(child);
  }
  for (const node of skipped) {
    if (visible >= INITIAL_MIN_ROWS) break;
    expanded.add(node.pid);
    visible += node.children.length;
  }
  return expanded;
}

export function expandableProcesses(tree: ProcessTree): Set<number> {
  const pids = new Set<number>();
  for (const node of tree.byPid.values()) if (node.children.length > 0) pids.add(node.pid);
  return pids;
}

/** Processes whose ancestors are all open, in reading order. */
export function visibleProcesses(tree: ProcessTree, expanded: ReadonlySet<number>): ProcessNode[] {
  const visible: ProcessNode[] = [];
  const stack = [...tree.roots].reverse();
  while (stack.length > 0) {
    const node = stack.pop()!;
    visible.push(node);
    if (!expanded.has(node.pid)) continue;
    for (let i = node.children.length - 1; i >= 0; i -= 1) stack.push(node.children[i]);
  }
  return visible;
}
