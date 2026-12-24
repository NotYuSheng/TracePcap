package com.tracepcap.monitor.dto;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;
import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class ChangeEventDto {
  /** Bumped by each person's save; send it back when saving to be told of a conflicting edit (#444). */
  private long editVersion;

  private UUID id;
  private UUID networkId;
  private UUID fromSnapshotId;
  private UUID toSnapshotId;
  private String changeType;
  private String entityType;
  private String entityKey;
  /**
   * The name of the device behind {@link #entityKey} (a MAC, or an address in the capture the
   * change was found in), when it has one besides its address (#648); else null.
   */
  private String deviceName;
  private Map<String, Object> oldValue;
  private Map<String, Object> newValue;
  private String severity;
  private LocalDateTime detectedAt;
  private boolean reviewed;
  private String notes;
}
