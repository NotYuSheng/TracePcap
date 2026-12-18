import { saveBlob } from '@/utils/saveBlob';
import { apiClient } from '@/services/api/client';
import { MONITOR_ENDPOINTS } from '@/services/api/endpoints';
import type {
  Network,
  NetworkSettings,
  NetworkSnapshot,
  ChangeEvent,
  BaselineDefinition,
  BaselineEntryType,
  SubnetOverrideInput,
} from '../types/monitor.types';

/** A network made from a bundle (#482): rows imported by kind, and anything left out with why. */
export interface NetworkBundleImport {
  networkId: string;
  name: string;
  imported: Record<string, number>;
  skipped: string[];
}

export const monitorService = {
  // ── Networks ────────────────────────────────────────────────────────────────

  listNetworks: (): Promise<Network[]> =>
    apiClient.get<Network[]>(MONITOR_ENDPOINTS.NETWORKS).then(r => r.data),

  getNetwork: (id: string): Promise<Network> =>
    apiClient.get<Network>(MONITOR_ENDPOINTS.NETWORK(id)).then(r => r.data),

  createNetwork: (name: string, description?: string): Promise<Network> =>
    apiClient
      .post<Network>(MONITOR_ENDPOINTS.NETWORKS, { name, description })
      .then(r => r.data),

  /** Replaces the network's settings (#488): the inactivity rule the drift panels apply. */
  updateNetworkSettings: (id: string, settings: NetworkSettings): Promise<NetworkSettings> =>
    apiClient.put<NetworkSettings>(MONITOR_ENDPOINTS.NETWORK_SETTINGS(id), settings).then(r => r.data),

  updateNetwork: (id: string, name: string, description: string, editVersion?: number): Promise<Network> =>
    apiClient
      .patch<Network>(MONITOR_ENDPOINTS.NETWORK(id), { name, description, editVersion })
      .then(r => r.data),

  deleteNetwork: (id: string): Promise<void> =>
    apiClient.delete(MONITOR_ENDPOINTS.NETWORK(id)).then(() => undefined),

  /** The network as a bundle another deployment can import (#482), saved as a file. */
  exportNetwork: async (id: string, name: string): Promise<void> => {
    const { data } = await apiClient.get(MONITOR_ENDPOINTS.NETWORK_BUNDLE(id));
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    saveBlob(blob, `${name.replace(/[^A-Za-z0-9._-]+/g, '-')}.tracepcap-network.json`);
  },

  /** Makes a new network from a bundle; nothing existing changes. */
  importNetwork: (bundle: unknown): Promise<NetworkBundleImport> =>
    apiClient.post<NetworkBundleImport>(MONITOR_ENDPOINTS.NETWORK_IMPORTS, bundle).then(r => r.data),

  // ── Snapshots ───────────────────────────────────────────────────────────────

  listSnapshots: (networkId: string): Promise<NetworkSnapshot[]> =>
    apiClient
      .get<NetworkSnapshot[]>(MONITOR_ENDPOINTS.SNAPSHOTS(networkId))
      .then(r => r.data),

  addSnapshot: (
    networkId: string,
    fileId: string,
    subnetOverrides?: SubnetOverrideInput[],
  ): Promise<NetworkSnapshot> =>
    apiClient
      .post<NetworkSnapshot>(MONITOR_ENDPOINTS.SNAPSHOTS(networkId), {
        fileId,
        ...(subnetOverrides && subnetOverrides.length > 0 ? { subnetOverrides } : {}),
      })
      .then(r => r.data),

  removeSnapshot: (networkId: string, snapshotId: string): Promise<void> =>
    apiClient
      .delete(MONITOR_ENDPOINTS.SNAPSHOT(networkId, snapshotId))
      .then(() => undefined),

  // ── Change Events ───────────────────────────────────────────────────────────

  listChanges: (
    networkId: string,
    changeType?: string,
    severity?: string,
  ): Promise<ChangeEvent[]> => {
    const params = new URLSearchParams();
    if (changeType) params.set('changeType', changeType);
    if (severity) params.set('severity', severity);
    const query = params.toString();
    const url = query
      ? `${MONITOR_ENDPOINTS.CHANGES(networkId)}?${query}`
      : MONITOR_ENDPOINTS.CHANGES(networkId);
    return apiClient.get<ChangeEvent[]>(url).then(r => r.data);
  },

  patchChange: (
    networkId: string,
    eventId: string,
    patch: { reviewed?: boolean; notes?: string | null; editVersion?: number },
  ): Promise<ChangeEvent> =>
    apiClient
      .patch<ChangeEvent>(MONITOR_ENDPOINTS.CHANGE(networkId, eventId), patch)
      .then(r => r.data),

  // ── Baseline Definitions ────────────────────────────────────────────────────

  listDefinitions: (networkId: string): Promise<BaselineDefinition[]> =>
    apiClient
      .get<BaselineDefinition[]>(MONITOR_ENDPOINTS.BASELINE_DEFINITIONS(networkId))
      .then(r => r.data),

  createDefinition: (
    networkId: string,
    entryType: BaselineEntryType,
    entityKey: string,
    entityValue?: string,
    notes?: string,
  ): Promise<BaselineDefinition> =>
    apiClient
      .post<BaselineDefinition>(MONITOR_ENDPOINTS.BASELINE_DEFINITIONS(networkId), {
        entryType,
        entityKey,
        entityValue,
        notes,
      })
      .then(r => r.data),

  deleteDefinition: (networkId: string, id: string): Promise<void> =>
    apiClient
      .delete(`${MONITOR_ENDPOINTS.BASELINE_DEFINITIONS(networkId)}/${id}`)
      .then(() => undefined),
};
