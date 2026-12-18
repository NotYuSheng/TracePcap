import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { directApiUrl } from '@/services/api/directUrl';

/** An anonymised export of a capture (#1485). `key` is only in the answer that created it. */
export interface AnonymisedExport {
  id: string;
  fileId: string;
  status: 'PENDING' | 'RUNNING' | 'DONE' | 'FAILED';
  keepVendorPrefix: boolean;
  keepPayload: string[];
  createdBy?: string;
  createdAt: string;
  finishedAt?: string;
  packetCount?: number;
  addressCount?: number;
  macCount?: number;
  nameCount?: number;
  error?: string;
  /** The conversations page's filters it was cut to; absent for the whole capture. */
  filterQuery?: string;
  key?: string;
}

export interface AnonymisedExportRequest {
  keepVendorPrefix: boolean;
  keepPayload: string[];
  key?: string;
  filterQuery?: string;
}

export const anonymisedExportService = {
  list: async (fileId: string): Promise<AnonymisedExport[]> =>
    (await apiClient.get<AnonymisedExport[]>(API_ENDPOINTS.ANONYMISED_EXPORTS(fileId))).data,
  create: async (fileId: string, request: AnonymisedExportRequest): Promise<AnonymisedExport> =>
    (await apiClient.post<AnonymisedExport>(API_ENDPOINTS.ANONYMISED_EXPORTS(fileId), request)).data,
  remove: async (id: string): Promise<void> => {
    await apiClient.delete(API_ENDPOINTS.ANONYMISED_EXPORT(id));
  },
  downloadUrl: (id: string): string => directApiUrl(API_ENDPOINTS.ANONYMISED_EXPORT_DOWNLOAD(id)),
  mappingUrl: (id: string): string => directApiUrl(API_ENDPOINTS.ANONYMISED_EXPORT_MAPPING(id)),
  /** Its conversations as CSV, under the same mapping as its pcap. */
  conversationsUrl: (id: string): string => directApiUrl(API_ENDPOINTS.ANONYMISED_EXPORT_CONVERSATIONS(id)),
};
