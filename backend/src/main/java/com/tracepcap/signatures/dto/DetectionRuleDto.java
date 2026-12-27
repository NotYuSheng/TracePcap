package com.tracepcap.signatures.dto;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** A detection rule as the API returns it (#925). */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class DetectionRuleDto {
  private UUID id;
  /** GLOBAL today; NETWORK and CAPTURE arrive in #925 phase 3. */
  private String scope;
  /** For a CAPTURE rule: its capture. */
  private UUID fileId;
  /** For a NETWORK rule: its network. */
  private UUID networkId;
  /** For a NETWORK rule: its network's name, for labelling matches (filled when listing). */
  private String networkName;
  /** The rule this one was promoted from, if any. */
  private UUID promotedFrom;
  private String name;
  private String description;
  private String severity;
  private boolean enabled;
  private DetectionRuleRequest.Match match;
  private List<DetectionRuleRequest.PayloadPattern> payloadContains;
  private List<DetectionRuleRequest.RegexPattern> payloadRegex;
  private boolean matchAll;
  /** Classification hint (#926): matching hosts are probably this device type. */
  private String deviceType;
  /** The hint's weight, 1 to 100. */
  private Integer deviceTypeWeight;

  /** The protocol its matches are named (#358); null for none. */
  private String protocolName;
  /** The MITRE ATT&CK tactic its matches show (#1481); null for none. */
  private String attackTacticId;
  /** The technique under it; null for the tactic alone. */
  private String attackTechniqueId;
  private int version;
  private LocalDateTime createdAt;
  private String createdBy;
  private LocalDateTime updatedAt;
  private String updatedBy;
}
