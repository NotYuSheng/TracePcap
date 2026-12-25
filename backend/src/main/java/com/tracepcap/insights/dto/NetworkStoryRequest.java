package com.tracepcap.insights.dto;

import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * What a network story covers: the captures from {@code fromSnapshotId} to {@code toSnapshotId}
 * (both included; either left out means the network's first or last), written for {@code
 * audience} (TECHNICAL, EXECUTIVE, OT) with {@code focus} (SECURITY, OPERATIONAL, COMPLIANCE).
 */
@Data
@NoArgsConstructor
@AllArgsConstructor
public class NetworkStoryRequest {
  private UUID fromSnapshotId;
  private UUID toSnapshotId;
  private String audience;
  private String focus;
}
