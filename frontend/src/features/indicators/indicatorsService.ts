import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { saveBlob } from '@/utils/saveBlob';

/** Mirrors IndicatorService.Indicator (#1489). */
export interface Indicator {
  type: 'IPV4_ADDR' | 'IPV6_ADDR' | 'DOMAIN_NAME' | 'URL' | 'FILE_SHA256' | 'JA3' | 'JA4' | 'HASSH';
  value: string;
  /** 0 to 100. */
  confidence: number;
  sources: string[];
  firstSeen: string | null;
  lastSeen: string | null;
  malware: string[];
  techniques: string[];
}

export const TYPE_LABEL: Record<Indicator['type'], string> = {
  IPV4_ADDR: 'IPv4',
  IPV6_ADDR: 'IPv6',
  DOMAIN_NAME: 'Domain',
  URL: 'URL',
  FILE_SHA256: 'SHA-256',
  JA3: 'JA3',
  JA4: 'JA4',
  HASSH: 'HASSH',
};

export type IndicatorFormat = 'stix' | 'csv' | 'json';

export const indicatorsService = {
  list: async (fileId: string) => (await apiClient.get<Indicator[]>(API_ENDPOINTS.INDICATORS(fileId))).data,

  /** Downloads them as a STIX 2.1 bundle, CSV, or the JSON list. */
  download: async (fileId: string, format: IndicatorFormat) => {
    const url =
      format === 'stix' ? API_ENDPOINTS.INDICATORS_STIX(fileId)
      : format === 'csv' ? API_ENDPOINTS.INDICATORS_CSV(fileId)
      : API_ENDPOINTS.INDICATORS_JSON(fileId);
    const response = await apiClient.get(url, { responseType: 'blob' });
    const name =
      format === 'stix' ? `tracepcap-stix-${fileId}.json`
      : format === 'csv' ? `tracepcap-indicators-${fileId}.csv`
      : `tracepcap-indicators-${fileId}.json`;
    saveBlob(response.data as Blob, name);
  },
};
