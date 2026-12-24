import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import type { Schema } from '@/services/api/contract';

/** A monitored network's artifacts across its snapshots (#1536). */
export type NetworkArtifactSummary = Schema<'NetworkArtifactSummary'>;
export type ArtifactSeen = Schema<'ArtifactSeen'>;
export type RevealLoginRequest = Schema<'RevealLoginRequest'>;
export type RevealedSecretInCapture = Schema<'RevealedSecretInCapture'>;

interface NetworkSectionPaths {
  websites: Schema<'PagedResponseNetworkWebsite'>;
  certificates: Schema<'PagedResponseNetworkCertificate'>;
  'user-agents': Schema<'PagedResponseNetworkUserAgent'>;
  'dns-names': Schema<'PagedResponseNetworkDnsName'>;
  'web-requests': Schema<'PagedResponseNetworkWebRequest'>;
  files: Schema<'PagedResponseNetworkFile'>;
  credentials: Schema<'PagedResponseNetworkCredential'>;
}

/** A section a network's Artifacts view has. */
export type NetworkArtifactKey = keyof NetworkSectionPaths;
export type NetworkArtifactPage<K extends NetworkArtifactKey> = NetworkSectionPaths[K];
/** One row: the capture section's row, plus where across the snapshots it was seen. */
export type NetworkArtifactRow<K extends NetworkArtifactKey> = NonNullable<
  NetworkArtifactPage<K>['data']
>[number];

const SECTION_URL: Record<NetworkArtifactKey, (networkId: string) => string> = {
  websites: API_ENDPOINTS.NETWORK_ARTIFACT_WEBSITES,
  certificates: API_ENDPOINTS.NETWORK_ARTIFACT_CERTIFICATES,
  'user-agents': API_ENDPOINTS.NETWORK_ARTIFACT_USER_AGENTS,
  'dns-names': API_ENDPOINTS.NETWORK_ARTIFACT_DNS_NAMES,
  'web-requests': API_ENDPOINTS.NETWORK_ARTIFACT_WEB_REQUESTS,
  files: API_ENDPOINTS.NETWORK_ARTIFACT_FILES,
  credentials: API_ENDPOINTS.NETWORK_ARTIFACT_CREDENTIALS,
};

export const networkArtifactsService = {
  async summary(networkId: string): Promise<NetworkArtifactSummary> {
    return (await apiClient.get<NetworkArtifactSummary>(API_ENDPOINTS.NETWORK_ARTIFACTS(networkId)))
      .data;
  },

  async section<K extends NetworkArtifactKey>(
    networkId: string,
    section: K,
    params: { q?: string; newOnly: boolean; page: number; pageSize: number }
  ): Promise<NetworkArtifactPage<K>> {
    const res = await apiClient.get<NetworkArtifactPage<K>>(SECTION_URL[section](networkId), {
      params: {
        q: params.q || undefined,
        newOnly: params.newOnly || undefined,
        page: params.page,
        pageSize: params.pageSize,
      },
    });
    return res.data;
  },

  /**
   * Every secret one login sent across the network's captures. The server checks the permission
   * and audits each credential it reads, as revealing it in its capture does.
   */
  async reveal(networkId: string, login: RevealLoginRequest): Promise<RevealedSecretInCapture[]> {
    const res = await apiClient.post<Schema<'RevealedLogin'>>(
      API_ENDPOINTS.NETWORK_ARTIFACT_CREDENTIAL_REVEAL(networkId),
      login
    );
    return res.data.secrets ?? [];
  },
};
