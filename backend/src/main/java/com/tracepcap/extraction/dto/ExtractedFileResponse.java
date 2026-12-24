package com.tracepcap.extraction.dto;

import java.time.LocalDateTime;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ExtractedFileResponse {

  private UUID id;
  private UUID conversationId;
  private String filename;
  private String mimeType;
  private Long fileSize;
  private String sha256;
  private String extractionMethod;
  private String skippedReason;
  /** Where an HTTP download came from (http://host/path?query); null for carved files. */
  private String sourceUrl;
  /** Where it came from beyond a URL: the SMB path, the email's From / To / Subject (#1483). */
  private String sourceDetail;
  /** The extracted file this one was inside (an attachment's .eml). */
  private UUID parentId;
  private LocalDateTime createdAt;

  /** A malware-scan verdict: "malicious", or null when not checked / no match (#1488). */
  private String scanVerdict;

  /** The verdict's detail: the malware family, or which check flagged it. */
  private String scanDetail;
}
