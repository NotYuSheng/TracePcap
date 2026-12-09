import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';

/** Downloads the capture's ATT&CK techniques as an ATT&CK Navigator layer file (#1480). */
export async function downloadNavigatorLayer(fileId: string): Promise<void> {
  const response = await apiClient.get(API_ENDPOINTS.ATTACK_NAVIGATOR_LAYER(fileId), { responseType: 'blob' });
  const url = URL.createObjectURL(response.data as Blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `tracepcap-attack-layer-${fileId}.json`;
  a.click();
  URL.revokeObjectURL(url);
}
