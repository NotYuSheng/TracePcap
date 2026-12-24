package com.tracepcap.monitor.dto;

import jakarta.validation.Valid;
import java.util.List;
import lombok.Data;

@Data
public class PatchSnapshotRequest {
  /** The editVersion the client loaded: a newer stored one means someone else saved since (409). Null skips the check. */
  private Long editVersion;

  private String context;
  private String notes;
  /** null = leave overrides unchanged; empty list = remove all (revert to global); non-empty = replace */
  private List<@Valid SubnetOverrideInput> subnetOverrides;
}
