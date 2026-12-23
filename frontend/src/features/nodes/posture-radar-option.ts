import type { RadarSeriesOption } from 'echarts/charts';
import type { RadarComponentOption } from 'echarts/components';
import type { ComposeOption } from 'echarts/core';
import type { ControlResult } from '$/api/types';

export type PostureRadarOption = ComposeOption<RadarSeriesOption | RadarComponentOption>;

/** Fewer axes than this do not enclose an area. */
export const MIN_RADAR_CATEGORIES = 3;

export interface CategoryRisk {
  category: string;
  label: string;
  /** Risk points earned. A warning on a lightly weighted control can add 0. */
  earned: number;
  /** Risk points if every control failed. */
  possible: number;
  /** earned / possible, 0 (best) to 1 (worst). */
  risk: number;
}

/** "disk_encryption" becomes "Disk encryption". Categories come from the API. */
export function categoryLabel(category: string): string {
  const words = category.replace(/_/g, ' ').trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/**
 * Risk per category, normalized like the overall score in
 * pkg/posture/scoring.go: `score` holds risk points, not points earned for
 * compliance, and `max_score` is the control's weight. Categories without any
 * weight cannot be normalized and are left out.
 */
export function riskByCategory(controls: ControlResult[]): CategoryRisk[] {
  const totals = new Map<string, { earned: number; possible: number }>();
  for (const { category, score, max_score: maxScore } of controls) {
    const total = totals.get(category) ?? { earned: 0, possible: 0 };
    total.earned += score;
    total.possible += maxScore;
    totals.set(category, total);
  }
  return [...totals]
    .filter(([, { possible }]) => possible > 0)
    .map(([category, { earned, possible }]) => ({
      category,
      label: categoryLabel(category),
      earned,
      possible,
      risk: Math.min(1, Math.max(0, earned / possible)),
    }));
}

/** Breaks a label at spaces so long category names fit beside the radar. */
export function wrapLabel(label: string, lineLength = 19): string {
  const lines: string[] = [];
  for (const word of label.split(' ')) {
    const last = lines.at(-1);
    if (last !== undefined && last.length + word.length < lineLength) {
      lines[lines.length - 1] = `${last} ${word}`;
    } else {
      lines.push(word);
    }
  }
  return lines.join('\n');
}

/** One axis per category, from 0% risk at the center to 100% at the edge. */
export function buildPostureRadarOption({
  categories,
  formatPercent,
  animate,
}: {
  categories: CategoryRisk[];
  formatPercent: (share: number) => string;
  animate: boolean;
}): PostureRadarOption {
  const itemStyle = { color: 'var(--signal)', borderColor: 'var(--bg-2)', borderWidth: 2 };
  return {
    animation: animate,
    animationDuration: 600,
    animationEasing: 'cubicOut',
    animationDurationUpdate: 420,
    radar: {
      radius: '62%',
      splitNumber: 4,
      axisNameGap: 10,
      axisName: { color: 'var(--text-2)', fontSize: 11, lineHeight: 13, fontFamily: 'inherit' },
      axisLine: { lineStyle: { color: 'var(--border)' } },
      splitLine: { lineStyle: { color: 'var(--border)' } },
      splitArea: { show: false },
      indicator: categories.map(({ label }, index) => ({
        // Short lines, so labels also fit beside the radar on a phone.
        name: wrapLabel(label, 12),
        min: 0,
        max: 100,
        // The scale is printed once, on the vertical axis.
        axisLabel: {
          show: index === 0,
          color: 'var(--text-3)',
          fontSize: 10,
          fontFamily: 'inherit',
          showMinLabel: false,
          formatter: (value: number) => (value % 50 === 0 ? formatPercent(value / 100) : ''),
        },
      })),
    },
    series: [
      {
        id: 'risk',
        type: 'radar',
        // Every value is listed beside the chart, so nothing needs a pointer.
        silent: true,
        symbol: 'circle',
        symbolSize: 8,
        itemStyle,
        lineStyle: { color: 'var(--signal)', width: 2 },
        areaStyle: { color: 'var(--signal)', opacity: 0.14 },
        data: [{ value: categories.map(({ risk }) => risk * 100) }],
      },
    ],
  };
}
