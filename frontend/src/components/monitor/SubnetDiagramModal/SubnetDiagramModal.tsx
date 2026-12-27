import { formatDate } from '@/utils/formatters/time';
import { useState, useEffect, useCallback, useMemo } from 'react';
import { Button } from '@/components/ui/button';
import { NativeSelect } from '@/components/ui/native-select';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { Spinner } from '@components/common/Spinner/Spinner';
import { NetworkGraph } from '@/components/network/NetworkGraph';
import { EntityDetailModal } from '@components/common/EntityDetailModal';
import { ipInCidr } from '@/utils/ipClassification';
import { apiClient } from '@/services/api/client';
import { networkService } from '@/features/network/services/networkService';
import { conversationService } from '@/features/conversation/services/conversationService';
import type { SubnetDefinition } from '@/features/subnets/types/subnet.types';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import type { GraphNode } from '@/features/network/types';
import type { ConversationFilters } from '@/features/conversation/types';
import type { Conversation } from '@/types';
import { InfoIcon, NetworkIcon } from 'lucide-react';

interface SubnetDiagramModalProps {
  subnet: SubnetDefinition;
  snapshots: NetworkSnapshot[];
  onHide: () => void;
  defaultSnapId?: string;
}

interface HostClassification {
  ip: string | null;
  mac: string | null;
  manufacturer: string | null;
  deviceType: string | null;
  confidence: number | null;
  ttl: number | null;
}

export function SubnetDiagramModal({
  subnet,
  snapshots,
  onHide,
  defaultSnapId,
}: SubnetDiagramModalProps) {
  const sorted = useMemo(
    () => [...snapshots].sort((a, b) => a.snapshotOrder - b.snapshotOrder),
    [snapshots]
  );
  const [selectedSnapId, setSelectedSnapId] = useState(
    defaultSnapId ?? sorted[sorted.length - 1]?.id ?? ''
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<ReturnType<typeof networkService.buildNetworkGraph>['edges']>(
    []
  );
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);

  const selectedSnap = sorted.find(s => s.id === selectedSnapId);

  const load = useCallback(
    async (snapId: string) => {
      const snap = sorted.find(s => s.id === snapId);
      if (!snap) return;
      setLoading(true);
      setError(null);
      setNodes([]);
      setEdges([]);
      try {
        const filters: ConversationFilters = {
          ip: '',
          port: '',
          payloadContains: '',
          protocols: [],
          l7Protocols: [],
          apps: [],
          categories: [],
          hasRisks: false,
          fileTypes: [],
          riskTypes: [],
          customSignatures: [],
          suricataAlerts: [],
          deviceTypes: [],
          countries: [],
          sortBy: 'startTime' as ConversationFilters['sortBy'],
          sortDir: 'desc' as ConversationFilters['sortDir'],
          page: 1,
          pageSize: 10000,
        };
        const [convResponse, hostClassifications] = await Promise.all([
          conversationService.getConversations(snap.fileId, filters),
          apiClient
            .get<HostClassification[]>(`/files/${snap.fileId}/host-classifications`)
            .then(r => r.data)
            .catch(() => [] as HostClassification[]),
        ]);

        // Filter conversations to those involving at least one IP in this subnet
        const allConvs = convResponse.data as Conversation[];
        const subnetConvs = allConvs.filter(
          c => ipInCidr(c.endpoints[0].ip, subnet.cidr) || ipInCidr(c.endpoints[1].ip, subnet.cidr)
        );

        if (subnetConvs.length === 0) {
          setLoading(false);
          return;
        }

        const graph = networkService.buildNetworkGraph(
          subnetConvs,
          undefined,
          10000,
          hostClassifications as Parameters<typeof networkService.buildNetworkGraph>[3],
          0 // no node limit
        );
        setNodes(graph.nodes);
        setEdges(graph.edges);
      } catch {
        setError('Failed to load subnet traffic data.');
      } finally {
        setLoading(false);
      }
    },
    [sorted, subnet.cidr]
  );

  useEffect(() => {
    if (selectedSnapId) load(selectedSnapId);
  }, [selectedSnapId, load]);

  return (
    <>
      <Dialog
        open
        onOpenChange={open => {
          if (!open) onHide();
        }}
      >
        <DialogContent className="sm:max-w-5xl" aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>
              <NetworkIcon className="mr-2" aria-hidden="true" />
              {subnet.label ? (
                <>
                  {subnet.label}{' '}
                  <span
                    className="font-mono font-normal text-muted-foreground"
                    style={{ fontSize: '0.85em' }}
                  >
                    ({subnet.cidr})
                  </span>
                </>
              ) : (
                <span className="font-mono">{subnet.cidr}</span>
              )}
            </DialogTitle>
          </DialogHeader>

          <div className="p-0" style={{ height: '75vh', display: 'flex', flexDirection: 'column' }}>
            {/* Snapshot selector */}
            <div className="flex items-center gap-2 px-4 py-2 border-b">
              <small className="text-muted-foreground font-semibold">Snapshot:</small>
              <NativeSelect
                size="sm"
                style={{ width: 'auto', minWidth: 240 }}
                value={selectedSnapId}
                onChange={e => setSelectedSnapId(e.target.value)}
              >
                {sorted.map((s, i) => (
                  <option key={s.id} value={s.id}>
                    {i + 1}. {s.fileName}
                  </option>
                ))}
              </NativeSelect>
              {selectedSnap?.startTime && (
                <small className="text-muted-foreground">
                  {formatDate(selectedSnap.startTime as unknown as string)}
                </small>
              )}
              <small className="text-muted-foreground ml-auto">
                {nodes.length} node{nodes.length !== 1 ? 's' : ''} · {edges.length} edge
                {edges.length !== 1 ? 's' : ''}
              </small>
            </div>

            {/* Graph area */}
            <div style={{ flex: 1, position: 'relative', minHeight: 0 }}>
              {loading && (
                <div className="flex items-center justify-center h-full">
                  <Spinner animation="border" className="mr-2" />
                  <span className="text-muted-foreground">Loading subnet traffic…</span>
                </div>
              )}
              {error && (
                <div className="flex items-center justify-center h-full">
                  <div className="text-destructive text-sm">{error}</div>
                </div>
              )}
              {!loading && !error && nodes.length === 0 && (
                <div className="flex items-center justify-center h-full flex-col gap-2">
                  <NetworkIcon
                    style={{ fontSize: '2rem' }}
                    className="text-muted-foreground"
                    aria-hidden="true"
                  />
                  <span className="text-muted-foreground text-sm">
                    No traffic found in {subnet.cidr} for this snapshot.
                  </span>
                </div>
              )}
              {!loading && !error && nodes.length > 0 && (
                <NetworkGraph
                  key={`${subnet.cidr}-${selectedSnapId}`}
                  nodes={nodes}
                  edges={edges}
                  onNodeClick={node => setSelectedNode(node)}
                />
              )}
            </div>
          </div>

          <DialogFooter className="py-2">
            {subnet.description && (
              <small className="text-muted-foreground mr-auto">
                <InfoIcon className="mr-1" aria-hidden="true" />
                {subnet.description}
              </small>
            )}
            <Button variant="outline" size="sm" onClick={onHide}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {selectedNode && selectedSnap && (
        <EntityDetailModal
          entityType={selectedNode.data.isL2 ? 'DEVICE' : 'IP'}
          entityKey={
            selectedNode.data.isL2
              ? (selectedNode.data.mac ?? selectedNode.data.ip)
              : selectedNode.data.ip
          }
          displayName={selectedNode.data.ip}
          fileId={selectedSnap.fileId}
          onClose={() => setSelectedNode(null)}
        />
      )}
    </>
  );
}
