import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { saveBlob } from '@/utils/saveBlob';

/** Downloads the capture's ATT&CK techniques as an ATT&CK Navigator layer file (#1480). */
export async function downloadNavigatorLayer(fileId: string): Promise<void> {
  const response = await apiClient.get(API_ENDPOINTS.ATTACK_NAVIGATOR_LAYER(fileId), { responseType: 'blob' });
  saveBlob(response.data as Blob, `tracepcap-attack-layer-${fileId}.json`);
}
