package com.tracepcap.insights.repository;

import com.tracepcap.insights.entity.NetworkStoryEntity;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface NetworkStoryRepository extends JpaRepository<NetworkStoryEntity, UUID> {

  /** The network's latest story, whatever its range. */
  Optional<NetworkStoryEntity> findTopByNetworkIdOrderByGeneratedAtDesc(UUID networkId);

  /** The latest story over exactly this range. */
  Optional<NetworkStoryEntity> findTopByNetworkIdAndFromSnapshotIdAndToSnapshotIdOrderByGeneratedAtDesc(
      UUID networkId, UUID fromSnapshotId, UUID toSnapshotId);
}
