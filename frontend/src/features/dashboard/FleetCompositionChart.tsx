import { useMemo, useRef, useState } from 'react';
import { SunburstChart } from 'echarts/charts';
import { TooltipComponent } from 'echarts/components';
import { use as registerModules } from 'echarts/core';
import { useTranslation } from 'react-i18next';
import type { EnvStats } from '$/api/stats';
import { prefersReducedMotion } from '$/components/charts/chart-utils';
import { EChart } from '$/components/charts/EChart';
import { useLocale } from '$/i18n/useLocale';
import { cn } from '$/lib/cn';
import {
  buildFleetOption,
  FLEET_PLATFORM_COLOR,
  platformTotals,
  toFleetEnvironments,
  type FleetNode,
  type FleetPlatform,
} from './fleet-composition-option';

registerModules([SunburstChart, TooltipComponent]);

const PLATFORM_LABEL_KEY: Record<FleetPlatform, string> = {
  linux: 'charts.fleet.linux',
  darwin: 'charts.fleet.macos',
  windows: 'charts.fleet.windows',
  other: 'charts.fleet.other',
  unknown: 'charts.fleet.unknown',
};

const ROW = 'flex w-full items-center gap-2 rounded px-2 py-1 text-start';

export interface FleetCompositionChartProps {
  /** StatsResponse.environments; undefined while loading. */
  environments: EnvStats[] | undefined;
  isError?: boolean;
}

export default function FleetCompositionChart({
  environments,
  isError = false,
}: FleetCompositionChartProps) {
  const { t } = useTranslation();
  const { formatNumber } = useLocale();
  const [selectedUuid, setSelectedUuid] = useState<string | null>(null);
  const allButtonRef = useRef<HTMLButtonElement>(null);

  const fleet = useMemo(() => toFleetEnvironments(environments ?? []), [environments]);
  const populated = useMemo(() => fleet.filter(({ total }) => total > 0), [fleet]);
  // With one populated environment its ring would be a plain circle, so its
  // platforms are shown directly. A selection that has since emptied or
  // disappeared falls back to the whole fleet.
  const canDrill = populated.length > 1;
  const focused = canDrill
    ? (populated.find(({ uuid }) => uuid === selectedUuid) ?? null)
    : (populated[0] ?? null);
  const drilledIn = canDrill && focused !== null;

  const scope = focused ? [focused] : populated;
  const fleetTotal = populated.reduce((sum, { total }) => sum + total, 0);
  const scopeTotal = scope.reduce((sum, { total }) => sum + total, 0);
  const platforms = platformTotals(scope);

  const percent = (count: number, total: number) =>
    formatNumber(total > 0 ? count / total : 0, { style: 'percent', maximumFractionDigits: 1 });
  const nodes = (count: number) => t('charts.fleet.nodes', { count, value: formatNumber(count) });

  const option = useMemo(
    () =>
      buildFleetOption({
        environments: fleet,
        focused,
        platformLabel: (platform) => t(PLATFORM_LABEL_KEY[platform]),
        describe: (count, share) =>
          t('charts.fleet.nodesShare', {
            count,
            value: formatNumber(count),
            percent: formatNumber(share, { style: 'percent', maximumFractionDigits: 1 }),
          }),
        interactive: canDrill,
        animate: !prefersReducedMotion(),
      }),
    [fleet, focused, canDrill, t, formatNumber],
  );
  const events = {
    click: ({ data }: { data?: Partial<FleetNode> }) => {
      if (!canDrill) return;
      setSelectedUuid(drilledIn ? null : (data?.envUuid ?? null));
    },
  };

  let body;
  if (!environments) {
    body = isError ? (
      <p role="alert" className="py-10 text-center text-xs text-[color:var(--danger)]">
        {t('charts.fleet.error')}
      </p>
    ) : (
      <div role="status" aria-label={t('charts.fleet.loading')} className="h-[390px] animate-pulse rounded-md bg-[color:var(--bg-3)]" />
    );
  } else if (fleetTotal === 0) {
    body = (
      <p className="py-10 text-center text-xs text-[color:var(--text-3)]">
        {t('charts.fleet.empty')}
      </p>
    );
  } else {
    const chartLabel = focused
      ? t('charts.fleet.ariaEnvironment', { name: focused.name, nodes: nodes(scopeTotal) })
      : t('charts.fleet.ariaFleet', {
          nodes: nodes(scopeTotal),
          environments: formatNumber(populated.length),
        });
    const center = (
      <>
        <span className="block text-lg font-semibold leading-tight text-[color:var(--text-1)]">
          {formatNumber(scopeTotal)}
        </span>
        <span className="block max-w-20 truncate text-xs text-[color:var(--text-3)]">
          {focused ? focused.name : t('charts.fleet.nodesUnit', { count: scopeTotal })}
        </span>
      </>
    );
    body = (
      <div className="grid items-center gap-4 @min-[42rem]:grid-cols-2">
        <div className="relative">
          <figure role="img" aria-label={chartLabel}>
            <EChart option={option} events={events} className="h-64 w-full" />
          </figure>
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-center">
            {drilledIn ? (
              <button
                type="button"
                // This button goes away with the selection, so hand focus on.
                onClick={() => {
                  setSelectedUuid(null);
                  allButtonRef.current?.focus();
                }}
                aria-label={t('charts.fleet.back')}
                title={t('charts.fleet.back')}
                className="pointer-events-auto rounded-md p-1 hover:bg-[color:var(--bg-3)] focus-visible:outline-2 focus-visible:outline-[color:var(--signal)]"
              >
                {center}
              </button>
            ) : (
              <div aria-hidden>{center}</div>
            )}
          </div>
        </div>

        {/* Sized here because base.css makes buttons inherit their font. */}
        <div className="grid min-w-0 items-start gap-3 text-xs @sm:grid-cols-2 @min-[42rem]:grid-cols-1">
          <ul aria-label={t('charts.fleet.platforms')}>
            {platforms.map(({ key, count }) => (
              <li key={key} className={ROW}>
                <span
                  aria-hidden
                  className="h-2 w-2 shrink-0 rounded-full"
                  style={{ background: FLEET_PLATFORM_COLOR[key] }}
                />
                <span className="min-w-0 flex-1 truncate text-[color:var(--text-2)]">
                  {t(PLATFORM_LABEL_KEY[key])}
                </span>
                <span className="font-medium tabular-nums text-[color:var(--text-1)]">
                  {formatNumber(count)}
                </span>
                <span className="w-12 text-end tabular-nums text-[color:var(--text-3)]">
                  {percent(count, scopeTotal)}
                </span>
              </li>
            ))}
          </ul>

          {fleet.length > 1 && (
            <ul
              aria-label={t('charts.fleet.environments')}
              className="max-h-36 overflow-y-auto border-t border-[color:var(--border)] pt-2 @sm:border-t-0 @sm:pt-0 @min-[42rem]:border-t @min-[42rem]:pt-2"
            >
              {canDrill && (
                <li>
                  <EnvironmentButton
                    ref={allButtonRef}
                    name={t('charts.fleet.allEnvironments')}
                    count={formatNumber(fleetTotal)}
                    pressed={!focused}
                    onClick={() => setSelectedUuid(null)}
                  />
                </li>
              )}
              {fleet.map((env) => (
                <li key={env.uuid}>
                  {canDrill && env.total > 0 ? (
                    <EnvironmentButton
                      name={env.name}
                      count={formatNumber(env.total)}
                      pressed={focused?.uuid === env.uuid}
                      onClick={() =>
                        setSelectedUuid(focused?.uuid === env.uuid ? null : env.uuid)
                      }
                    />
                  ) : (
                    <div className={cn(ROW, 'text-[color:var(--text-3)]')}>
                      <span className="min-w-0 flex-1 truncate">{env.name}</span>
                      <span className="tabular-nums">{formatNumber(env.total)}</span>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    );
  }

  return (
    <section
      aria-label={t('charts.fleet.title')}
      className="@container rounded-lg border border-[color:var(--border)] bg-[color:var(--bg-2)] p-4"
    >
      <div className="mb-3">
        <h2 className="font-display text-sm font-semibold text-[color:var(--text-1)]">
          {t('charts.fleet.title')}
        </h2>
        <p className="text-xs text-[color:var(--text-3)]">
          {t(canDrill ? 'charts.fleet.subtitleDrill' : 'charts.fleet.subtitle')}
        </p>
      </div>
      {body}
    </section>
  );
}

function EnvironmentButton({
  name,
  count,
  pressed,
  onClick,
  ref,
}: {
  name: string;
  count: string;
  pressed: boolean;
  onClick: () => void;
  ref?: React.Ref<HTMLButtonElement>;
}) {
  return (
    <button
      ref={ref}
      type="button"
      aria-pressed={pressed}
      onClick={onClick}
      className={cn(
        ROW,
        'text-[color:var(--text-2)] hover:bg-[color:var(--bg-3)] focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-[color:var(--signal)]',
        pressed && 'bg-[color:var(--accent-soft)] text-[color:var(--text-1)]',
      )}
    >
      <span className="min-w-0 flex-1 truncate">{name}</span>
      <span className="tabular-nums">{count}</span>
    </button>
  );
}
