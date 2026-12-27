package com.tracepcap.monitor.dto;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;
import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class NetworkSnapshotDto {
  /** Bumped by each person's save; send it back when saving to be told of a conflicting edit (#444). */
  private long editVersion;

  private UUID id;
  private UUID networkId;
  private UUID fileId;
  private String fileName;
  private int snapshotOrder;
  private LocalDateTime startTime;
  private LocalDateTime endTime;
  /** True when {@link #startTime} was set by hand (#359); {@link #capturedStartTime} is then the capture's own. */
  private boolean startTimeOverridden;
  /** The capture's own first packet time, whatever the start shown. */
  private LocalDateTime capturedStartTime;
  private Integer packetCount;
  private Long totalBytes;
  private long changeCount;
  private long criticalCount;
  /** Distinct absolute security signals present in this snapshot's capture (IDS/risks/sigs/file types). */
  private long securitySignalCount;
  private String context;
  private String notes;
  private boolean hasInsights;
  private LocalDateTime addedAt;
  private List<SnapshotSubnetOverrideDto> subnetOverrides;
}
