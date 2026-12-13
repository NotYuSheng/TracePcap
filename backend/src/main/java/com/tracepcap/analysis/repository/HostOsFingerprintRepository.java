package com.tracepcap.analysis.repository;

import com.tracepcap.analysis.entity.HostOsFingerprintEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface HostOsFingerprintRepository extends JpaRepository<HostOsFingerprintEntity, Long> {

  List<HostOsFingerprintEntity> findByFileIdAndIpOrderByConfidenceDesc(UUID fileId, String ip);

  List<HostOsFingerprintEntity> findByFileId(UUID fileId);

  @Modifying
  @Query("DELETE FROM HostOsFingerprintEntity e WHERE e.fileId = :fileId")
  void deleteByFileId(@Param("fileId") UUID fileId);
}
