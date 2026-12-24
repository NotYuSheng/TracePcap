package com.tracepcap.extraction.repository;

import com.tracepcap.extraction.entity.ExtractedFileEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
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

  /**
   * The next files, by id after {@code after}, not yet scanned with the scanner setup {@code
   * signature} (#1488): the backfill's keyset page.
   */
  @Query(
      "select e from ExtractedFileEntity e where (e.scannedWith is null or e.scannedWith <> :signature)"
          + " and e.id > :after order by e.id")
  List<ExtractedFileEntity> findNotScannedWith(
      @Param("signature") String signature, @Param("after") UUID after, Pageable page);

  /**
   * With no scanner on, every stored file is unscanned: clears verdicts left by a scanner that's
   * since been turned off, in one statement, with no bytes read.
   */
  @Modifying
  @Query(
      "update ExtractedFileEntity e set e.scanVerdict = null, e.scanDetail = null,"
          + " e.scannedWith = :signature where e.scannedWith is null or e.scannedWith <> :signature")
  int markAllScannedWith(@Param("signature") String signature);
}
