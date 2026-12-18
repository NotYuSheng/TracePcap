import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import type { Schema } from '@/services/api/contract';

/** How many of each artifact a capture revealed (#1528). */
export type ArtifactSummary = Schema<'ArtifactSummary'>;

interface SectionPaths {
  websites: Schema<'PagedResponseWebsite'>;
  'dns-names': Schema<'PagedResponseDnsName'>;
  'web-requests': Schema<'PagedResponseWebRequest'>;
  certificates: Schema<'PagedResponseCertificate'>;
  'user-agents': Schema<'PagedResponseUserAgent'>;
  credentials: Schema<'PagedResponseCredential'>;
}
type Page<P extends keyof SectionPaths> = SectionPaths[P];

/** A section served by the artifacts API (Files has its own page). */
export type ArtifactSectionKey = keyof SectionPaths;
/** One row of a section. */
export type ArtifactRow<K extends ArtifactSectionKey> = NonNullable<Page<K>['data']>[number];
export type ArtifactPage<K extends ArtifactSectionKey> = Page<K>;

const SECTION_URL: Record<ArtifactSectionKey, (fileId: string) => string> = {
  websites: API_ENDPOINTS.ARTIFACT_WEBSITES,
  'dns-names': API_ENDPOINTS.ARTIFACT_DNS_NAMES,
  'web-requests': API_ENDPOINTS.ARTIFACT_WEB_REQUESTS,
  certificates: API_ENDPOINTS.ARTIFACT_CERTIFICATES,
  'user-agents': API_ENDPOINTS.ARTIFACT_USER_AGENTS,
  credentials: API_ENDPOINTS.ARTIFACT_CREDENTIALS,
};

export const artifactsService = {
  async summary(fileId: string): Promise<ArtifactSummary> {
    return (await apiClient.get<ArtifactSummary>(API_ENDPOINTS.ARTIFACTS(fileId))).data;
  },

  async section<K extends ArtifactSectionKey>(
    fileId: string,
    section: K,
    params: { q?: string; page: number; pageSize: number }
  ): Promise<ArtifactPage<K>> {
    const res = await apiClient.get<ArtifactPage<K>>(SECTION_URL[section](fileId), {
      params: { q: params.q || undefined, page: params.page, pageSize: params.pageSize },
    });
    return res.data;
  },

  /** One captured password. The server checks the permission and writes the audit entry. */
  async revealCredential(fileId: string, credentialId: number): Promise<string> {
    const res = await apiClient.post<Schema<'RevealedSecret'>>(
      API_ENDPOINTS.ARTIFACT_CREDENTIAL_REVEAL(fileId, credentialId)
    );
    return res.data.secret ?? '';
  },
};
