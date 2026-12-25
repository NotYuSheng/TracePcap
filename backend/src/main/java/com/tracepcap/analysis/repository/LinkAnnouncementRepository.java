package com.tracepcap.analysis.repository;

import com.tracepcap.analysis.entity.LinkAnnouncementEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface LinkAnnouncementRepository extends JpaRepository<LinkAnnouncementEntity, Long> {

  /** What the devices on one host announced (#1459). */
  List<LinkAnnouncementEntity> findByFileIdAndIpOrderByProtocolAscIdAsc(UUID fileId, String ip);

  /** A capture's announcements over one protocol: its STP bridges (#1463). */
  List<LinkAnnouncementEntity> findByFileIdAndProtocol(UUID fileId, String protocol);

  /** Every host's announcements in a capture, in the per-host order. */
  List<LinkAnnouncementEntity> findByFileIdOrderByIpAscProtocolAscIdAsc(UUID fileId);

  @Modifying
  @Query("DELETE FROM LinkAnnouncementEntity a WHERE a.fileId = :fileId")
  void deleteByFileId(@Param("fileId") UUID fileId);
}
