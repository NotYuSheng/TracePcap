package com.tracepcap.monitor.controller;

import com.tracepcap.monitor.dto.SnapshotTechniquesDto;
import com.tracepcap.monitor.service.SnapshotTechniqueService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/monitor/networks/{networkId}/attack-techniques")
@RequiredArgsConstructor
@Tag(name = "Monitor ATT&CK", description = "MITRE ATT&CK techniques across a network's snapshots")
public class NetworkAttackController {

  private final SnapshotTechniqueService techniques;

  @GetMapping
  @Operation(summary = "Each snapshot's ATT&CK techniques, in snapshot order, marking the ones new to the network")
  public List<SnapshotTechniquesDto> list(@PathVariable UUID networkId) {
    return techniques.overview(networkId);
  }
}
