package com.tracepcap.analysis.repository;

import com.tracepcap.analysis.entity.CapturedCredentialEntity;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface CapturedCredentialRepository extends JpaRepository<CapturedCredentialEntity, Long> {

  Optional<CapturedCredentialEntity> findByIdAndFileId(Long id, UUID fileId);

  long countByFileId(UUID fileId);

  @Modifying
  @Query("DELETE FROM CapturedCredentialEntity e WHERE e.fileId = :fileId")
  void deleteByFileId(@Param("fileId") UUID fileId);

  @Modifying
  @Query("DELETE FROM CapturedCredentialEntity e WHERE e.fileId = :fileId AND e.secretKind = :kind")
  void deleteByFileIdAndSecretKind(@Param("fileId") UUID fileId, @Param("kind") String kind);
}
