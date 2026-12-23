import { useMemo } from 'react';
import { RadarChart } from 'echarts/charts';
import { RadarComponent } from 'echarts/components';
import { use as registerModules } from 'echarts/core';
import { useTranslation } from 'react-i18next';
import type { ControlResult } from '$/api/types';
import { prefersReducedMotion } from '$/components/charts/chart-utils';
import { EChart } from '$/components/charts/EChart';
import { useLocale } from '$/i18n/useLocale';
import {
  buildPostureRadarOption,
  MIN_RADAR_CATEGORIES,
  riskByCategory,
} from './posture-radar-option';

registerModules([RadarChart, RadarComponent]);

export interface PostureRadarProps {
  /**
   * PostureScore.controls, or the subset still counted in the score. undefined
   * while loading; null, as the API sends it, when there are none.
   */
  controls: ControlResult[] | null | undefined;
  isError?: boolean;
}

export default function PostureRadar({ controls, isError = false }: PostureRadarProps) {
  const { t } = useTranslation();
  const { formatNumber } = useLocale();

  const categories = useMemo(() => riskByCategory(controls ?? []), [controls]);
  const option = useMemo(
    () =>
      buildPostureRadarOption({
        categories,
        formatPercent: (share) => formatNumber(share, { style: 'percent' }),
        animate: !prefersReducedMotion(),
      }),
    [categories, formatNumber],
  );

  const percent = (share: number) =>
    formatNumber(share, { style: 'percent', maximumFractionDigits: 0 });
  const byRisk = [...categories].sort((a, b) => b.risk - a.risk);
  const showRadar = categories.length >= MIN_RADAR_CATEGORIES;

  let body;
  if (controls === undefined) {
    body = isError ? (
      <p role="alert" className="py-8 text-center text-xs text-[color:var(--danger)]">
        {t('charts.posture.error')}
      </p>
    ) : (
      <div role="status" aria-label={t('charts.posture.loading')} className="h-80 animate-pulse rounded-md bg-[color:var(--bg-3)]" />
    );
  } else if (categories.length === 0) {
    body = (
      <p className="py-8 text-center text-xs text-[color:var(--text-3)]">
        {t('charts.posture.empty')}
      </p>
    );
  } else {
    const worst = byRisk[0];
    body = (
      <div className={showRadar ? 'grid items-center gap-4 @3xl:grid-cols-[3fr_2fr]' : undefined}>
        {showRadar && (
          <figure
            role="img"
            aria-label={
              worst.risk > 0
                ? t('charts.posture.aria', {
                    count: categories.length,
                    category: worst.label,
                    percent: percent(worst.risk),
                  })
                : t('charts.posture.ariaClear', { count: categories.length })
            }
          >
            <EChart option={option} className="h-80 w-full" />
          </figure>
        )}
        <ul aria-label={t('charts.posture.title')} className="space-y-2">
          {byRisk.map(({ category, label, earned, possible, risk }) => (
            <li key={category} className="text-xs">
              <div className="flex items-baseline gap-3">
                <span className="min-w-0 flex-1 truncate text-[color:var(--text-2)]" title={label}>
                  {label}
                </span>
                <span className="tabular-nums text-[color:var(--text-3)]">
                  {t('charts.posture.points', {
                    earned: formatNumber(earned),
                    possible: formatNumber(possible),
                  })}
                </span>
                <span className="w-10 text-end font-medium tabular-nums text-[color:var(--text-1)]">
                  {percent(risk)}
                </span>
              </div>
              {!showRadar && (
                <div aria-hidden className="mt-1 h-2 overflow-hidden rounded-full bg-[color:var(--bg-3)]">
                  <div
                    className="h-full rounded-r bg-[color:var(--signal)] transition-[width]"
                    style={{ width: `${risk * 100}%` }}
                  />
                </div>
              )}
            </li>
          ))}
        </ul>
      </div>
    );
  }

  return (
    <section
      aria-label={t('charts.posture.title')}
      className="rounded-lg border border-[color:var(--border)] bg-[color:var(--bg-2)] p-4 @container"
    >
      <div className="mb-3">
        <h3 className="font-display text-sm font-semibold text-[color:var(--text-1)]">
          {t('charts.posture.title')}
        </h3>
        <p className="text-xs text-[color:var(--text-3)]">{t('charts.posture.scale')}</p>
      </div>
      {body}
    </section>
  );
}
