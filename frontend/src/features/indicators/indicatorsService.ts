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

export type IndicatorFormat =
  | 'stix'
  | 'csv'
  | 'json'
  | 'zeek-intel'
  | 'blocklist-addresses'
  | 'blocklist-domains';

/** Where each format comes from, and the file it saves as. */
const FILES: Record<IndicatorFormat, (fileId: string) => { url: string; name: string }> = {
  stix: id => ({ url: API_ENDPOINTS.INDICATORS_STIX(id), name: `tracepcap-stix-${id}.json` }),
  csv: id => ({ url: API_ENDPOINTS.INDICATORS_CSV(id), name: `tracepcap-indicators-${id}.csv` }),
  json: id => ({ url: API_ENDPOINTS.INDICATORS_JSON(id), name: `tracepcap-indicators-${id}.json` }),
  'zeek-intel': id => ({
    url: API_ENDPOINTS.INDICATORS_ZEEK_INTEL(id),
    name: `tracepcap-zeek-intel-${id}.dat`,
  }),
  'blocklist-addresses': id => ({
    url: API_ENDPOINTS.INDICATORS_BLOCKLIST(id, 'addresses'),
    name: `tracepcap-blocklist-addresses-${id}.txt`,
  }),
  'blocklist-domains': id => ({
    url: API_ENDPOINTS.INDICATORS_BLOCKLIST(id, 'domains'),
    name: `tracepcap-blocklist-domains-${id}.txt`,
  }),
};

export const indicatorsService = {
  list: async (fileId: string) =>
    (await apiClient.get<Indicator[]>(API_ENDPOINTS.INDICATORS(fileId))).data,

  /** Downloads them as a STIX 2.1 bundle, CSV, the JSON list, or a file for a sensor. */
  download: async (fileId: string, format: IndicatorFormat) => {
    const { url, name } = FILES[format](fileId);
    const response = await apiClient.get(url, { responseType: 'blob' });
    saveBlob(response.data as Blob, name);
  },
};
