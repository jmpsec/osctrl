import { z } from 'zod';

/**
 * URL search params of the environment Baselines page: the selected baseline,
 * its node status filter and page. A malformed value falls back to its default.
 */
export const baselinesSearchSchema = z.object({
  baseline: z.number().int().positive().optional().catch(undefined),
  status: z.enum(['baseline', 'drifted', 'unknown']).optional().catch(undefined),
  page: z.number().int().positive().optional().catch(undefined),
});

export type BaselinesSearch = z.infer<typeof baselinesSearchSchema>;
