package com.tracepcap.monitor.repository;

import com.tracepcap.monitor.entity.NetworkEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

@Repository
public interface NetworkRepository extends JpaRepository<NetworkEntity, UUID> {

  List<NetworkEntity> findAllByOrderByCreatedAtDesc();

  /** The row, locked until the transaction ends: an edit checks and bumps its edit_version under it (#444). */
  @org.springframework.data.jpa.repository.Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
  @org.springframework.data.jpa.repository.Query("SELECT e FROM NetworkEntity e WHERE e.id = :id")
  java.util.Optional<com.tracepcap.monitor.entity.NetworkEntity> findForEdit(
      @org.springframework.data.repository.query.Param("id") java.util.UUID id);
}
