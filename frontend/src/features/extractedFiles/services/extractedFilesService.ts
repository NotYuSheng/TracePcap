import { apiClient } from '@/services/api/client';
import { directApiUrl } from '@/services/api/directUrl';
import { API_ENDPOINTS } from '@/services/api/endpoints';

/** A file extracted from a PCAP, or one detected but skipped (when `skippedReason` is set). */
export interface ExtractedFile {
  id: string;
  conversationId: string | null;
  filename: string | null;
  mimeType: string | null;
  fileSize: number | null;
  sha256: string | null;
  extractionMethod: string | null;
  skippedReason: string | null;
  /** Where an HTTP download came from (http://host/path?query); null for carved files. */
  sourceUrl?: string | null;
  /** Where it came from beyond a URL: the SMB path, the email's From / To / Subject, the TFTP file (#1483). */
  sourceDetail?: string | null;
  /** The extracted file this one was inside: an attachment's email. */
  parentId?: string | null;
  createdAt: string;
  /** A malware-scan verdict: 'malicious', or null when not checked / no match (#1488). */
  scanVerdict?: string | null;
  /** The verdict's detail: the malware family, or which check flagged it. */
  scanDetail?: string | null;
}

/** A file that was detected but not stored because it exceeded the per-file size limit. */
export interface SkippedFile {
  id: string;
  conversationId: string | null;
  filename: string | null;
  fileSize: number | null;
}

/**
 * Which extraction limits were hit for a capture (so results may be incomplete), plus the limit
 * values in effect. Empty lists / zero counts mean the corresponding limit was not reached.
 */
export interface ExtractionWarnings {
  /**
   * Where extraction got to (#1372); null when it's off. It runs after the analysis commits, so it
   * can still be RUNNING on a completed capture.
   */
  status?: 'RUNNING' | 'DONE' | 'FAILED' | null;
  /** Why it failed, when FAILED. */
  error?: string | null;
  matchLimitConversationIds: string[];
  conversationLimitSkippedCount: number;
  conversationLimitSkippedIds: string[];
  sizeLimitFiles: SkippedFile[];
  maxMatchesPerStream: number;
  maxStreamConversations: number;
  maxFileSizeMb: number;
}

/** Fetches all files extracted from the given PCAP. */
export async function getExtractedFiles(fileId: string): Promise<ExtractedFile[]> {
  const response = await apiClient.get<ExtractedFile[]>(API_ENDPOINTS.EXTRACTED_FILES(fileId));
  return response.data;
}

/** Fetches which extraction limits (if any) were hit while processing the given PCAP. */
export async function getExtractionWarnings(fileId: string): Promise<ExtractionWarnings> {
  const response = await apiClient.get<ExtractionWarnings>(
    API_ENDPOINTS.EXTRACTED_FILES_WARNINGS(fileId)
  );
  return response.data;
}

/** Fetches the files extracted from a single conversation within a PCAP. */
export async function getExtractionsByConversation(
  fileId: string,
  conversationId: string
): Promise<ExtractedFile[]> {
  const response = await apiClient.get<ExtractedFile[]>(
    `${API_ENDPOINTS.EXTRACTED_FILES(fileId)}?conversationId=${conversationId}`
  );
  return response.data;
}

/** Builds the download URL for an extracted file (triggers an attachment download). */
export function getDownloadUrl(fileId: string, extractionId: string): string {
  return directApiUrl(API_ENDPOINTS.EXTRACTED_FILE_DOWNLOAD(fileId, extractionId));
}

/** Builds the inline-preview URL for an extracted file (browser-renderable types only). */
export function getPreviewUrl(fileId: string, extractionId: string): string {
  return directApiUrl(API_ENDPOINTS.EXTRACTED_FILE_PREVIEW(fileId, extractionId));
}

/** A captured web page or email as it was shown (#1490): sanitised HTML for a sandboxed frame. */
export interface RenderedView {
  extractionId: string;
  kind: 'page' | 'email';
  title: string | null;
  sourceUrl: string | null;
  html: string;
  inlined: number;
  missing: string[];
  headers: { name: string; value: string }[];
  attachments: { name: string; mimeType: string | null; size: number | null; extractionId: string | null }[];
}

/** Whether a file is something that can be shown as rendered: an HTML page or an email. */
export function renderableKind(file: ExtractedFile): 'page' | 'email' | null {
  const mime = (file.mimeType ?? '').toLowerCase();
  const name = (file.filename ?? '').toLowerCase();
  // The message itself, not one of its attachments (extracted the same way, under it).
  const message = file.extractionMethod === 'tshark_imf' && !file.parentId;
  if (mime === 'message/rfc822' || name.endsWith('.eml') || message) return 'email';
  if (mime === 'text/html' || mime === 'application/xhtml+xml' || name.endsWith('.html') || name.endsWith('.htm')) {
    return 'page';
  }
  return null;
}

/** Fetches the rendered view; the backend audits every call. */
export async function getRenderedView(fileId: string, extractionId: string): Promise<RenderedView> {
  return (await apiClient.get<RenderedView>(API_ENDPOINTS.EXTRACTED_FILE_RENDERED_VIEW(fileId, extractionId))).data;
}
