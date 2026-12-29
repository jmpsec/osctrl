import type { PostureProfile } from '$/api/types';

const POSTURE_QUERY_PREFIX = 'osctrl:posture:';

export function applyPostureProfileToSchedule(
  schedule: string,
  profile: PostureProfile,
  interval: number,
): string {
  let parsed: unknown;
  try {
    parsed = JSON.parse(schedule || '{}');
  } catch {
    throw new Error('Schedule must be a JSON object.');
  }
  if (parsed === null || Array.isArray(parsed) || typeof parsed !== 'object') {
    throw new Error('Schedule must be a JSON object.');
  }

  const entries = parsed as Record<string, unknown>;
  for (const [name, query] of Object.entries(profile.queries)) {
    const key = query.query_name || POSTURE_QUERY_PREFIX + name;
    const tags = (entries[key] as Record<string, unknown> | null | undefined)?.osctrl_tags;
    entries[key] = {
      query: query.query,
      interval,
      snapshot: query.snapshot,
      ...(query.platform ? { platform: query.platform } : {}),
      profile_id: profile.id,
      // A replaced query must not start to run on every host.
      ...(tags === undefined ? {} : { osctrl_tags: tags }),
    };
  }
  return JSON.stringify(entries, null, 2);
}
