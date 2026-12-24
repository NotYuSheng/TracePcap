package com.tracepcap.monitor.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

@Data
public class UpdateNetworkRequest {
  /** The editVersion the client loaded: a newer stored one means someone else saved since (409). Null skips the check. */
  private Long editVersion;

  @NotBlank @Size(max = 255) private String name;
  private String description;
}
