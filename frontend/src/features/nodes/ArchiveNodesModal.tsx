import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { archiveNodes, type ArchiveResult } from '$/api/nodes';
import { buttonClasses } from '$/components/atoms/Button';
import { ModalShell } from '$/components/feedback/ModalShell';
import { invalidateNodeStatusQueries } from '$/lib/node-status';
import { formatRelative } from '$/lib/time';

const STATUS: Record<ArchiveResult['status'], string> = {
  ready: 'Will be archived', archived: 'Archived', not_found: 'Not found', failed: 'Failed',
};

const count = (n: number) => `${n} node${n === 1 ? '' : 's'}`;

/** Shows what archiving the nodes would do, archives them, and shows any that failed. */
export function ArchiveNodesModal({ env, uuids, onClose }: {
  env: string;
  uuids: string[];
  /** changed is true once nodes may have been archived. */
  onClose: (changed: boolean) => void;
}) {
  const qc = useQueryClient();
  const preview = useQuery({
    queryKey: ['archive-preview', env, uuids],
    queryFn: () => archiveNodes(env, uuids, true),
    gcTime: 0,
    staleTime: Infinity,
    refetchOnReconnect: false,
  });
  const ready = (preview.data ?? []).filter((node) => node.status === 'ready');
  const archive = useMutation({
    mutationFn: () => archiveNodes(env, ready.map((node) => node.uuid), false),
    onSuccess: (results) => {
      if (results.every((node) => node.status === 'archived')) onClose(true);
    },
    // A request that broke off may still have archived some.
    onSettled: () => { void invalidateNodeStatusQueries(qc); },
  });
  const nodes = archive.data ?? preview.data ?? [];
  const active = ready.filter((node) => node.active).length;
  const missed = archive.data?.filter((node) => node.status !== 'archived').length ?? 0;
  const error = archive.error ?? preview.error;
  const close = () => onClose(!archive.isIdle);

  return (
    <ModalShell title="Archive nodes" titleId="archive-nodes-modal-title" onClose={close}>
      <div className="space-y-4 text-xs text-[color:var(--text-2)]">
        {preview.isPending && <p role="status">Checking {count(uuids.length)}...</p>}
        {preview.data && archive.isIdle && (
          <div className="space-y-1">
            <p>Archived nodes are removed from osctrl. A copy of each is kept in the archive.</p>
            {active > 0 && (
              <p className="font-semibold text-[color:var(--warning)]">
                {active} of them {active === 1 ? 'is still active and will enroll again as a new node' : 'are still active and will enroll again as new nodes'}.
              </p>
            )}
          </div>
        )}
        {missed > 0 && (
          <p role="alert" className="text-[color:var(--danger)]">
            {missed} of {count(nodes.length)} {missed === 1 ? 'was' : 'were'} not archived.
          </p>
        )}
        {error && <p role="alert" className="text-[color:var(--danger)]">{error.message}</p>}
        {nodes.length > 0 && (
          <div className="max-h-[45vh] overflow-y-auto rounded-md border border-[color:var(--border)]">
            <table className="w-full text-left">
              <thead className="sticky top-0 bg-[color:var(--bg-3)] text-[color:var(--text-3)]">
                <tr>
                  <th scope="col" className="px-3 py-2 font-semibold">Node</th>
                  <th scope="col" className="px-3 py-2 font-semibold">Last seen</th>
                  <th scope="col" className="px-3 py-2 font-semibold">Status</th>
                </tr>
              </thead>
              <tbody>
                {nodes.map((node) => (
                  <tr key={node.uuid} className="border-t border-[color:var(--border)]">
                    <td className="px-3 py-2 break-all">
                      <span className="block font-medium text-[color:var(--text-1)]">{node.hostname || '-'}</span>
                      <span className="font-mono text-[color:var(--text-3)]">{node.uuid}</span>
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap">
                      {node.last_seen.startsWith('0001') ? 'Never' : formatRelative(node.last_seen)}
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap">{STATUS[node.status]}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={close} className={buttonClasses({ variant: 'ghost' })}>
            {archive.data ? 'Done' : 'Cancel'}
          </button>
          {ready.length > 0 && !archive.data && (
            <button type="button" disabled={archive.isPending} onClick={() => archive.mutate()} className={buttonClasses({ variant: 'danger' })}>
              {archive.isPending ? 'Archiving...' : `Archive ${count(ready.length)}`}
            </button>
          )}
        </div>
      </div>
    </ModalShell>
  );
}
