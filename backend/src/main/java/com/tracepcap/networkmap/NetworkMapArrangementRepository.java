package com.tracepcap.networkmap;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface NetworkMapArrangementRepository extends JpaRepository<NetworkMapArrangementEntity, UUID> {

  List<NetworkMapArrangementEntity> findByFileIdOrderByNameAsc(UUID fileId);

  Optional<NetworkMapArrangementEntity> findByFileIdAndName(UUID fileId, String name);

  Optional<NetworkMapArrangementEntity> findByIdAndFileId(UUID id, UUID fileId);
}
