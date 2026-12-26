import { render, screen } from '@testing-library/react';
import { getInstanceByDom } from 'echarts/core';
import { beforeAll, describe, expect, it } from 'vitest';
import { i18n } from '$/i18n/i18n';
import type { ControlResult } from '$/api/types';
import PostureRadar from './PostureRadar';
import {
  buildPostureRadarOption,
  categoryLabel,
  riskByCategory,
  wrapLabel,
} from './posture-radar-option';

// 'cimode' makes t() return its key, so these tests do not depend on wording.
beforeAll(async () => {
  await i18n.changeLanguage('cimode');
});

function control(category: string, score: number, maxScore: number): ControlResult {
  return {
    category,
    score,
    max_score: maxScore,
    control_id: 'A.1',
    framework: 'ISO27001',
    title: '',
    description: '',
    status: score === 0 ? 'pass' : 'fail',
    severity: 'high',
    detail: '',
  };
}

const controls = [
  control('disk_encryption', 30, 30),
  control('users', 0, 20),
  control('users', 5, 20),
  control('patches', 0, 10),
];

describe('riskByCategory', () => {
  it('reads score as risk points out of the weight, so passing is 0', () => {
    expect(riskByCategory(controls).map(({ category, risk }) => [category, risk])).toEqual([
      ['disk_encryption', 1],
      ['users', 0.125],
      ['patches', 0],
    ]);
  });

  it('leaves out categories without weight instead of dividing by zero', () => {
    expect(riskByCategory([control('odd', 0, 0)])).toEqual([]);
  });
});

describe('labels', () => {
  it('makes category keys readable and wraps long ones', () => {
    expect(categoryLabel('disk_encryption')).toBe('Disk encryption');
    expect(categoryLabel('')).toBe('');
    expect(wrapLabel('Browser extensions firefox')).toBe('Browser extensions\nfirefox');
  });
});

describe('buildPostureRadarOption', () => {
  it('plots risk on a fixed 0 to 100 scale', () => {
    const option = buildPostureRadarOption({
      categories: riskByCategory(controls),
      formatPercent: String,
      animate: false,
    });

    expect(option.animation).toBe(false);
    expect(option.radar).toMatchObject({
      indicator: [
        { name: 'Disk\nencryption', min: 0, max: 100 },
        { name: 'Users', min: 0, max: 100 },
        { name: 'Patches', min: 0, max: 100 },
      ],
    });
    expect(option.series).toMatchObject([{ data: [{ value: [100, 12.5, 0] }] }]);
  });
});

describe('PostureRadar', () => {
  it('draws the radar and lists every value, riskiest first', () => {
    render(<PostureRadar controls={controls} />);

    expect(screen.getByRole('img')).toBeInTheDocument();
    expect(screen.getAllByRole('listitem').map((item) => item.textContent)).toEqual([
      expect.stringMatching(/^Disk encryption.*100%$/),
      expect.stringMatching(/^Users.*13%$/),
      expect.stringMatching(/^Patches.*0%$/),
    ]);
  });

  it('drops the axis of a removed category', () => {
    const four = [...controls, control('ssh_keys', 0, 10)];
    const { rerender } = render(<PostureRadar controls={four} />);
    rerender(<PostureRadar controls={controls} />);

    const chart = getInstanceByDom(screen.getByRole('img').firstElementChild as HTMLElement);
    const [radar] = chart?.getOption().radar as Array<{ indicator: unknown[] }>;
    expect(radar.indicator).toHaveLength(3);
  });

  it('falls back to bars below three categories', () => {
    const { container } = render(<PostureRadar controls={controls.slice(0, 3)} />);

    expect(screen.queryByRole('img')).not.toBeInTheDocument();
    expect(container.querySelector('[style="width: 100%;"]')).toBeInTheDocument();
    expect(container.querySelector('[style="width: 12.5%;"]')).toBeInTheDocument();
  });

  it('has loading, error and empty states', () => {
    const { rerender } = render(<PostureRadar controls={undefined} />);
    expect(screen.getByRole('status')).toBeInTheDocument();
    rerender(<PostureRadar controls={undefined} isError />);
    expect(screen.getByRole('alert')).toBeInTheDocument();
    rerender(<PostureRadar controls={null} />);
    expect(screen.getByText('charts.posture.empty')).toBeInTheDocument();
  });
});
