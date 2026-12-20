import { describe, it, expect, vi, beforeEach } from 'vitest';

const mockFetch = vi.fn();
vi.mock('./client', () => ({
  apiFetch: (...args: unknown[]) => mockFetch(...args),
}));

import {
  createBaseline,
  deleteBaseline,
  getNodeBaselineEvidence,
  getNodeDrift,
  listBaselineNodes,
  listBaselines,
  updateBaseline,
  type BaselineRequest,
} from './baselines';

const body: BaselineRequest = { name: 'gpu', tag_id: 0, category: 'gpu', expected: { driver: ['560.35.*'] }, max_age_minutes: 1440 };

describe('baselines API client', () => {
  beforeEach(() => {
    mockFetch.mockReset();
    mockFetch.mockResolvedValue({});
  });

  it('lists baselines of an environment', async () => {
    await listBaselines('dev');
    expect(mockFetch).toHaveBeenCalledWith('/api/v1/baselines/dev');
  });

  it('creates, updates and deletes with the right method and body', async () => {
    await createBaseline('dev', body);
    expect(mockFetch).toHaveBeenLastCalledWith('/api/v1/baselines/dev', expect.objectContaining({ method: 'POST', body: JSON.stringify(body) }));
    await updateBaseline('dev', 7, body);
    expect(mockFetch).toHaveBeenLastCalledWith('/api/v1/baselines/dev/7', expect.objectContaining({ method: 'PATCH', body: JSON.stringify(body) }));
    await deleteBaseline('dev', 7);
    expect(mockFetch).toHaveBeenLastCalledWith('/api/v1/baselines/dev/7', { method: 'DELETE' });
  });

  it('omits unset node filters', async () => {
    await listBaselineNodes('dev', 7);
    expect(mockFetch).toHaveBeenLastCalledWith('/api/v1/baselines/dev/7/nodes');
    await listBaselineNodes('dev', 7, { status: 'drifted', page: 2, page_size: 50 });
    expect(mockFetch).toHaveBeenLastCalledWith('/api/v1/baselines/dev/7/nodes?status=drifted&page=2&page_size=50');
  });

  it('encodes node uuids and categories', async () => {
    await getNodeBaselineEvidence('dev', 'A/B', 'gpu');
    expect(mockFetch).toHaveBeenLastCalledWith('/api/v1/nodes/dev/node/A%2FB/baseline-evidence/gpu');
    await getNodeDrift('dev', 'A/B');
    expect(mockFetch).toHaveBeenLastCalledWith('/api/v1/nodes/dev/node/A%2FB/drift');
  });
});
