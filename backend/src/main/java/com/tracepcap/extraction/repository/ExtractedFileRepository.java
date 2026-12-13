package com.tracepcap.extraction.repository;

import com.tracepcap.extraction.entity.ExtractedFileEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface ExtractedFileRepository extends JpaRepository<ExtractedFileEntity, UUID> {

  List<ExtractedFileEntity> findByFileIdOrderByCreatedAtAsc(UUID fileId);

  List<ExtractedFileEntity> findByFileIdAndSkippedReasonOrderByCreatedAtAsc(
      UUID fileId, String skippedReason);

  List<ExtractedFileEntity> findByConversationId(UUID conversationId);

  long countByConversationId(UUID conversationId);

  /** How many files the Files tab lists for a capture (#1528). */
  long countByFileId(UUID fileId);

  boolean existsByFileIdAndSha256(UUID fileId, String sha256);

  /** The file already stored with these contents, to link an attachment to its email (#1483). */
  java.util.Optional<ExtractedFileEntity> findFirstByFileIdAndSha256(UUID fileId, String sha256);
}
