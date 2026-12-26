import type { NodeTileSeries } from '$/api/stats';
import type { OsqueryNode } from '$/api/types';

/** Rows loaded at most. The tiles batch endpoint accepts up to 100 UUIDs. */
export const FLEET_HEATMAP_MAX_NODES = 50;
export const FLEET_HEATMAP_HOURS = 24;
/**
 * The server starts a series at UTC midnight, so one day of tiles is only
 * "today so far". Two always cover the trailing 24 hours.
 */
export const FLEET_HEATMAP_TILE_DAYS = 2;

export const HOUR_MS = 60 * 60 * 1000;
/** The server counts in uint16 and stops here, so this means "at least". */
const COUNTER_MAX = 65_535;

/** Lower bounds of the color steps. Fixed, so a color keeps its meaning. */
export const ACTIVITY_STEPS = [1, 10, 30, 100, 300, 1000] as const;

/**
 * One hue mixed towards the panel at the low end and towards the text color at
 * the high end, so contrast with the panel grows with activity in both themes.
 * Spaced for the largest even steps that keep the lowest at 2:1 on the panel.
 * CSS resolves these, so a theme change needs no redraw.
 */
export const ACTIVITY_COLORS = [
  'color-mix(in oklab, var(--accent) 50%, var(--bg-2))',
  'color-mix(in oklab, var(--accent) 70%, var(--bg-2))',
  'color-mix(in oklab, var(--accent) 90%, var(--bg-2))',
  'color-mix(in oklab, var(--accent) 85%, var(--text-1))',
  'color-mix(in oklab, var(--accent) 55%, var(--text-1))',
  'color-mix(in oklab, var(--accent) 25%, var(--text-1))',
] as const;

export interface FleetHeatmapRow {
  uuid: string;
  name: string;
  /**
   * Events per hour, oldest first. Null where the server sent no counter, and
   * for hours before the node enrolled.
   */
  hours: Array<number | null>;
  /** Null when no hour has data. */
  total: number | null;
  silentHours: number;
}

export interface FleetHeatmapData {
  /** Start of each column in epoch ms. The last is the hour in progress. */
  hourStarts: number[];
  rows: FleetHeatmapRow[];
  /** All nodes the caller can see in the environment, not only those loaded. */
  totalNodes: number;
}

/** Color step for an hour with activity; null for silent or missing hours. */
export function activityStep(value: number | null): number | null {
  if (value === null || value < 1) return null;
  return ACTIVITY_STEPS.filter((bound) => value >= bound).length - 1;
}

export function isCapped(value: number): boolean {
  return value >= COUNTER_MAX;
}

function hourlyCounts(
  tiles: NodeTileSeries | undefined,
  hourStarts: number[],
  enrolledAt: number,
): Array<number | null> {
  const start = tiles ? Date.parse(tiles.start) : NaN;
  if (!tiles || Number.isNaN(start) || tiles.bucket_seconds * 1000 !== HOUR_MS) {
    return hourStarts.map(() => null);
  }
  // Buckets normally start on the hour. One that does not goes to the hour it
  // starts in.
  return hourStarts.map((hour) => {
    const value = tiles.total[Math.ceil((hour - start) / HOUR_MS)] ?? null;
    // The server sends 0 for hours it never counted. A count from before the
    // enrollment date is kept: a node can enroll again under the same UUID.
    return value === 0 && hour + HOUR_MS <= enrolledAt ? null : value;
  });
}

/** Joins nodes with their tiles over the 24 hours up to `now`, busiest first. */
export function buildFleetHeatmap({
  nodes,
  tiles,
  totalNodes,
  now,
}: {
  nodes: Array<Pick<OsqueryNode, 'uuid' | 'hostname' | 'localname' | 'created_at'>>;
  tiles: Record<string, NodeTileSeries>;
  totalNodes: number;
  now: number;
}): FleetHeatmapData {
  const currentHour = Math.floor(now / HOUR_MS) * HOUR_MS;
  const hourStarts = Array.from(
    { length: FLEET_HEATMAP_HOURS },
    (_, index) => currentHour - (FLEET_HEATMAP_HOURS - 1 - index) * HOUR_MS,
  );
  const rows = nodes.map((node): FleetHeatmapRow => {
    const hours = hourlyCounts(
      tiles[node.uuid] ?? tiles[node.uuid.toUpperCase()],
      hourStarts,
      Date.parse(node.created_at),
    );
    const known = hours.filter((value) => value !== null);
    return {
      uuid: node.uuid,
      name: node.hostname || node.localname || node.uuid,
      hours,
      total: known.length > 0 ? known.reduce((sum, value) => sum + value, 0) : null,
      silentHours: known.filter((value) => value === 0).length,
    };
  });
  rows.sort((a, b) => (b.total ?? -1) - (a.total ?? -1));
  return { hourStarts, rows, totalNodes };
}
