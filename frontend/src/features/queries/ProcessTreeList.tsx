import { useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { ChevronRight } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { cn } from '$/lib/cn';
import { useLocale } from '$/i18n/useLocale';
import { visibleProcesses, type ProcessNode, type ProcessTree } from './process-tree';

/** Rows added at a time, so opening thousands of processes stays quick. */
export const LIST_STEP = 500;
const MAX_INDENT = 24;

export interface ProcessTreeListProps {
  tree: ProcessTree;
  expanded: ReadonlySet<number>;
  host: string;
  onToggle: (pid: number) => void;
}

/**
 * The tree as text, following the ARIA tree pattern. Rows are flat siblings
 * with aria-level instead of nested elements, so depth is unlimited.
 */
export function ProcessTreeList({ tree, expanded, host, onToggle }: ProcessTreeListProps) {
  const { t } = useTranslation();
  const { formatNumber } = useLocale();
  const treeRef = useRef<HTMLDivElement>(null);
  const [limit, setLimit] = useState(LIST_STEP);
  const [activePid, setActivePid] = useState<number | null>(null);

  const visible = useMemo(() => visibleProcesses(tree, expanded), [tree, expanded]);
  const rows = visible.slice(0, limit);
  // The one tab stop. It falls back to the first row when its process is gone.
  const activeIndex = Math.max(0, rows.findIndex(({ pid }) => pid === activePid));

  // Positions among siblings, without searching each parent's children.
  const positions = useMemo(() => {
    const byPid = new Map<number, [position: number, size: number]>();
    const groups = [tree.roots, ...Array.from(tree.byPid.values(), ({ children }) => children)];
    for (const group of groups) {
      group.forEach(({ pid }, index) => byPid.set(pid, [index + 1, group.length]));
    }
    return byPid;
  }, [tree]);

  const focusRow = (node: ProcessNode | null | undefined) => {
    if (!node) return;
    setActivePid(node.pid);
    treeRef.current?.querySelector<HTMLElement>(`[data-pid="${node.pid}"]`)?.focus();
  };

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    const node = rows[activeIndex];
    const hasChildren = node.children.length > 0;
    const isOpen = expanded.has(node.pid);
    switch (event.key) {
      case 'ArrowDown': focusRow(rows[activeIndex + 1]); break;
      case 'ArrowUp': focusRow(rows[activeIndex - 1]); break;
      case 'Home': focusRow(rows[0]); break;
      case 'End': focusRow(rows[rows.length - 1]); break;
      case 'ArrowRight':
        if (hasChildren && !isOpen) onToggle(node.pid);
        else if (hasChildren) focusRow(rows[activeIndex + 1]);
        break;
      case 'ArrowLeft':
        if (hasChildren && isOpen) onToggle(node.pid);
        else focusRow(node.parent);
        break;
      case 'Enter':
      case ' ':
        if (hasChildren) onToggle(node.pid);
        break;
      default: return;
    }
    event.preventDefault();
  };

  return (
    <div className="flex min-h-0 flex-col rounded-md border border-[color:var(--border)] bg-[color:var(--bg-1)]">
      <div
        ref={treeRef}
        role="tree"
        // Indentation, paths and commands read left to right in every language.
        dir="ltr"
        aria-label={t('charts.processTree.listLabel', { host })}
        onKeyDown={onKeyDown}
        className="min-h-0 overflow-auto py-1"
      >
        {rows.map((node, index) => {
          const hasChildren = node.children.length > 0;
          const isOpen = hasChildren && expanded.has(node.pid);
          const [position, size] = positions.get(node.pid)!;
          const command = node.cmdline || node.path;
          return (
            <div
              key={node.pid}
              role="treeitem"
              data-pid={node.pid}
              aria-level={node.depth + 1}
              aria-posinset={position}
              aria-setsize={size}
              aria-expanded={hasChildren ? isOpen : undefined}
              tabIndex={index === activeIndex ? 0 : -1}
              onFocus={() => setActivePid(node.pid)}
              onClick={() => { if (hasChildren) onToggle(node.pid); }}
              style={{ paddingLeft: 8 + Math.min(node.depth, MAX_INDENT) * 16 }}
              className={cn(
                'group flex items-start gap-2 py-1 pr-3 text-xs text-[color:var(--text-1)]',
                'hover:bg-[color:var(--bg-3)] focus:bg-[color:var(--bg-3)]',
                'focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2',
                'focus-visible:outline-[color:var(--signal)]',
                hasChildren && 'cursor-pointer',
              )}
            >
              <ChevronRight
                aria-hidden
                className={cn(
                  'mt-0.5 size-3.5 shrink-0 text-[color:var(--text-3)]',
                  isOpen && 'rotate-90',
                  !hasChildren && 'invisible',
                )}
              />
              <span className="shrink-0 font-medium">
                {node.name || t('charts.processTree.unnamed')}
              </span>{' '}
              <span className="shrink-0 font-mono-tabular text-[color:var(--text-2)]">
                {t('charts.processTree.pid')} {node.pid}
              </span>{' '}
              {hasChildren && !isOpen && (
                <span className="shrink-0 tabular-nums text-[color:var(--text-2)]">
                  +{formatNumber(node.descendants)}
                </span>
              )}{' '}
              {node.rootReason === 'missing-parent' && (
                <span className="shrink-0 text-[color:var(--text-2)]">
                  {node.parentPid === null
                    ? t('charts.processTree.noParent')
                    : t('charts.processTree.parentMissing', { pid: node.parentPid })}
                </span>
              )}
              {node.rootReason === 'cycle' && (
                <span className="shrink-0 text-[color:var(--text-2)]">
                  {t('charts.processTree.parentLoop', { pid: node.parentPid })}
                </span>
              )}{' '}
              {/* One line until the row is hovered or focused. */}
              <span className="min-w-0 truncate font-mono-tabular text-[color:var(--text-2)] group-hover:whitespace-normal group-hover:break-all group-focus:whitespace-normal group-focus:break-all">
                {node.cmdline && node.path && !node.cmdline.startsWith(node.path)
                  ? `${node.path} · ${node.cmdline}`
                  : command}
              </span>
            </div>
          );
        })}
      </div>
      {visible.length > rows.length && (
        <div className="flex shrink-0 items-center gap-3 border-t border-[color:var(--border)] px-3 py-2 text-xs text-[color:var(--text-2)]">
          <span>
            {t('charts.processTree.listLimited', {
              shown: formatNumber(rows.length),
              open: formatNumber(visible.length),
            })}
          </span>
          <button
            type="button"
            onClick={() => setLimit((current) => current + LIST_STEP)}
            className="rounded-md border border-[color:var(--border)] px-3 py-1 font-medium hover:bg-[color:var(--bg-3)] hover:text-[color:var(--text-1)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]"
          >
            {t('charts.processTree.showMore')}
          </button>
        </div>
      )}
    </div>
  );
}
