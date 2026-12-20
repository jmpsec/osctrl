import { useQuery } from '@tanstack/react-query';
import { getFeatures } from '$/api/features';
import { listEnvironments } from '$/api/environments';
import { canReadNodeData, envCaps } from '$/lib/access';
import { useMe } from '$/lib/useMe';

/**
 * Whether the baseline feature is on and what the current user may do with
 * baselines in env. Mirrors the server: reading needs node data access
 * (dataScope above none), writing needs environment admin.
 */
export function useBaselineAccess(env: string) {
  const { data: features, isLoading: featuresLoading } = useQuery({
    queryKey: ['features'],
    queryFn: () => getFeatures(),
    staleTime: 5 * 60_000,
  });
  const { data: me, isLoading: meLoading } = useMe();
  const { data: envs, isLoading: envsLoading } = useQuery({
    queryKey: ['environments'],
    queryFn: () => listEnvironments(),
    staleTime: 60_000,
  });
  const envUuid = envs?.find((e) => e.name === env || e.uuid === env)?.uuid ?? '';
  return {
    loading: featuresLoading || meLoading || envsLoading,
    enabled: features?.baselines === true,
    canRead: canReadNodeData(me, envUuid),
    canManage: envCaps(me, envUuid).manage,
  };
}
