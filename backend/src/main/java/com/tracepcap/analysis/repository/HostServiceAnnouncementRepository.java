package com.tracepcap.analysis.repository;

import com.tracepcap.analysis.entity.HostServiceAnnouncementEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface HostServiceAnnouncementRepository extends JpaRepository<HostServiceAnnouncementEntity, Long> {

  List<HostServiceAnnouncementEntity> findByFileIdAndIpOrderByProtocolAsc(UUID fileId, String ip);

  @Modifying
  @Query("DELETE FROM HostServiceAnnouncementEntity e WHERE e.fileId = :fileId")
  void deleteByFileId(@Param("fileId") UUID fileId);
}
