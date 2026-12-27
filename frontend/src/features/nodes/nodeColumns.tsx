import { useRef, useState, type KeyboardEvent, type PointerEvent } from 'react';
import { useTranslation } from 'react-i18next';

const STORAGE_KEY = 'osctrl.nodes.column-widths';
const MIN_WIDTH = 64;
const MAX_WIDTH = 4000;
const KEY_STEP = 16;
const CHECKBOX_WIDTH = 40;
/** Least room for the hostname while it takes the leftover width. */
const HOSTNAME_MIN_WIDTH = 200;

/** Default widths in px. Hostname has none: it takes the leftover width. */
const DEFAULT_WIDTHS = {
  status: 110,
  health: 120,
  hostname: undefined,
  tags: 160,
  system: 170,
  activity: 120,
  posture: 150,
  heatmap: 240,
};

export type NodeColumn = keyof typeof DEFAULT_WIDTHS;
type Widths = Partial<Record<NodeColumn, number>>;

function clamp(width: number): number {
  return Math.round(Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, width)));
}

function loadWidths(): Widths {
  try {
    const stored = JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? '{}') as Record<string, unknown>;
    const widths: Widths = {};
    for (const column of Object.keys(DEFAULT_WIDTHS) as NodeColumn[]) {
      const width = stored[column];
      if (typeof width === 'number' && width >= MIN_WIDTH && width <= MAX_WIDTH) widths[column] = width;
    }
    return widths;
  } catch {
    return {}; // blocked or unreadable storage: use the defaults
  }
}

export function useNodeColumnWidths() {
  const [widths, setWidths] = useState(loadWidths);

  function saveWidths(next: Widths) {
    setWidths(next);
    try {
      if (Object.keys(next).length > 0) window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      else window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      /* localStorage blocked: the widths last until the page is left */
    }
  }

  return { widths, setWidths, saveWidths };
}

export type NodeColumnWidths = ReturnType<typeof useNodeColumnWidths>;

/** Narrowest table that still leaves the hostname readable. */
export function nodeTableMinWidth(widths: Widths, columns: NodeColumn[]): number {
  return columns.reduce(
    (sum, column) => sum + (widths[column] ?? DEFAULT_WIDTHS[column] ?? HOSTNAME_MIN_WIDTH),
    CHECKBOX_WIDTH,
  );
}

export function NodeColGroup({ widths, columns }: { widths: Widths; columns: NodeColumn[] }) {
  return (
    <colgroup>
      <col style={{ width: CHECKBOX_WIDTH }} />
      {columns.map((column) => (
        <col key={column} data-column={column} style={{ width: widths[column] ?? DEFAULT_WIDTHS[column] }} />
      ))}
      {/* With a set hostname width, an empty last column takes the leftover
          width; otherwise the browser would stretch every column. */}
      {widths.hostname !== undefined && <col />}
    </colgroup>
  );
}

/** Grip on the end border of a header cell. The cell must be `relative`. */
export function ColumnResizeHandle({
  column,
  label,
  columnWidths: { widths, setWidths, saveWidths },
}: {
  column: NodeColumn;
  label: string;
  columnWidths: NodeColumnWidths;
}) {
  const { t } = useTranslation();
  const drag = useRef<{ x: number; from: number; next?: Widths } | null>(null);

  const measure = (cell: Element | null | undefined) => clamp(cell?.getBoundingClientRect().width ?? 0);
  const sign = (el: HTMLElement) => (getComputedStyle(el).direction === 'rtl' ? -1 : 1);

  // Resizing pins the hostname at its current width. If it kept taking the
  // leftover width, the border being dragged would move away from the pointer.
  function resized(el: HTMLElement, width: number): Widths {
    const hostname = el.closest('tr')?.querySelector('[data-column="hostname"]');
    return { ...widths, hostname: widths.hostname ?? measure(hostname), [column]: clamp(width) };
  }

  function onPointerDown(e: PointerEvent<HTMLButtonElement>) {
    if (e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    drag.current = { x: e.clientX, from: measure(e.currentTarget.closest('th')) };
  }

  function onPointerMove(e: PointerEvent<HTMLButtonElement>) {
    if (!drag.current) return;
    const { x, from, next } = drag.current;
    drag.current.next = resized(e.currentTarget, from + (e.clientX - x) * sign(e.currentTarget));
    if (!next) {
      setWidths(drag.current.next);
      return;
    }
    // Later moves only touch the <col>, so a long table is not rendered
    // again for every pixel.
    const col = e.currentTarget.closest('table')?.querySelector<HTMLElement>(`col[data-column="${column}"]`);
    if (col) col.style.width = `${drag.current.next[column]}px`;
  }

  function onDragEnd() {
    if (drag.current?.next) saveWidths(drag.current.next);
    drag.current = null;
  }

  function onKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    if (e.key === 'Enter') {
      saveWidths({});
    } else if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      const step = (e.key === 'ArrowRight' ? KEY_STEP : -KEY_STEP) * sign(e.currentTarget);
      saveWidths(resized(e.currentTarget, measure(e.currentTarget.closest('th')) + step));
    } else {
      return;
    }
    e.preventDefault();
  }

  return (
    <button
      type="button"
      aria-label={t('nodesTable.resizeColumn', { column: label })}
      title={t('nodesTable.resizeHint')}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onLostPointerCapture={onDragEnd}
      onMouseDown={(e) => e.preventDefault()} // no text selection while dragging
      onDoubleClick={() => saveWidths({})}
      onKeyDown={onKeyDown}
      className="group/resize absolute inset-y-0 end-0 flex w-2 cursor-col-resize touch-none justify-end focus-visible:outline focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[color:var(--signal)]"
    >
      <span
        aria-hidden
        className="my-2 w-px bg-[color:var(--border)] transition-colors group-hover/resize:bg-[color:var(--signal)] group-active/resize:bg-[color:var(--signal)]"
      />
    </button>
  );
}
