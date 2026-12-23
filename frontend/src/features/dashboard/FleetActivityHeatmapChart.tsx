import { useMemo } from 'react';
import { CustomChart } from 'echarts/charts';
import { GridComponent, TooltipComponent } from 'echarts/components';
import { use as registerModules, type ECElementEvent } from 'echarts/core';
import { EChart } from '$/components/charts/EChart';
import type { FleetHeatmapData } from './fleet-heatmap-data';
import { buildFleetHeatmapOption, cellAt, type FleetHeatmapText } from './fleet-heatmap-option';

registerModules([CustomChart, GridComponent, TooltipComponent]);

export interface FleetActivityHeatmapChartProps {
  data: FleetHeatmapData;
  /** Memoize it: the chart redraws when it changes. */
  text: FleetHeatmapText;
  label: string;
  rowHeight: number;
  onOpenNode: (uuid: string) => void;
}

/** Only the cells. The panel around it supplies names, hours and the table. */
export default function FleetActivityHeatmapChart({
  data,
  text,
  label,
  rowHeight,
  onOpenNode,
}: FleetActivityHeatmapChartProps) {
  const option = useMemo(() => buildFleetHeatmapOption(data, text), [data, text]);

  return (
    <figure role="img" aria-label={label} style={{ height: data.rows.length * rowHeight }}>
      <EChart
        option={option}
        className="h-full w-full"
        events={{
          click: ({ dataIndex }: ECElementEvent) => {
            const cell = cellAt(data, dataIndex);
            if (cell) onOpenNode(cell.row.uuid);
          },
        }}
      />
    </figure>
  );
}
