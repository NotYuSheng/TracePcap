package com.tracepcap.monitor.service;

import com.tracepcap.common.exception.FieldValidationException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import com.tracepcap.common.net.Cidr;
import java.util.Set;
import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.common.exception.InvalidFileException;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.common.exception.StaleEditException;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.entity.FileEntity.FileStatus;
import com.tracepcap.file.repository.FileRepository;
import com.tracepcap.monitor.spi.InsightPresence;
import com.tracepcap.monitor.dto.NetworkSnapshotDto;
import com.tracepcap.monitor.dto.PatchSnapshotRequest;
import com.tracepcap.monitor.dto.SnapshotSubnetOverrideDto;
import com.tracepcap.monitor.dto.SubnetOverrideInput;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.ChangeType;
import com.tracepcap.monitor.entity.NetworkEntity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.entity.SnapshotSubnetOverrideEntity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import com.tracepcap.monitor.repository.SnapshotSubnetOverrideRepository;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Slf4j
@Service
@RequiredArgsConstructor
@Transactional
public class SnapshotService {

  private final NetworkService networkService;
  private final NetworkSnapshotRepository snapshotRepository;
  private final FileRepository fileRepository;
  private final ChangeDetectionService changeDetectionService;
  private final NetworkChangeEventRepository changeEventRepository;
  private final InsightPresence insightPresence;
  private final SnapshotSubnetOverrideRepository subnetOverrideRepository;
  private final SubnetOverrideCarryForwardService subnetOverrideCarryForwardService;
  private final ConversationLookup conversationLookup;
  private final com.tracepcap.analysis.spi.NetworkRuleOverlay networkRuleOverlay;
  private final org.springframework.context.ApplicationEventPublisher events;
  private final org.springframework.beans.factory.ObjectProvider<com.tracepcap.common.net.SavedSubnetCidrs> savedSubnets;

  @Transactional(readOnly = true)
  public List<NetworkSnapshotDto> listSnapshots(UUID networkId) {
    networkService.findOrThrow(networkId);
    List<NetworkSnapshotEntity> snapshots =
        snapshotRepository.findByNetworkIdOrderBySnapshotOrderAsc(networkId);
    if (snapshots.isEmpty()) return List.of();

    List<UUID> ids = snapshots.stream().map(NetworkSnapshotEntity::getId).collect(Collectors.toList());
    Map<UUID, Long> changeCounts = changeEventRepository.countByToSnapshotIds(ids);
    Map<UUID, Long> criticalCounts = changeEventRepository.countCriticalByToSnapshotIds(ids);

    // Batch-fetch all subnet overrides to avoid N+1
    Map<UUID, List<SnapshotSubnetOverrideDto>> overridesMap =
        subnetOverrideRepository.findBySnapshotIdIn(ids).stream()
            .collect(Collectors.groupingBy(
                o -> o.getSnapshot().getId(),
                Collectors.mapping(this::toOverrideDto, Collectors.toList())));

    // Batch absolute security-signal counts, keyed by fileId (one query for all snapshots)
    Map<UUID, Long> securityCounts =
        securitySignalCounts(
            networkId,
            snapshots.stream().map(s -> s.getFile().getId()).distinct().collect(Collectors.toList()));

    // One query for every snapshot's insight flag, instead of one per row (#469).
    Set<UUID> withInsights = insightPresence.snapshotsWithInsights(ids);

    return snapshots.stream()
        .map(s -> toDto(
            s,
            changeCounts.getOrDefault(s.getId(), 0L),
            criticalCounts.getOrDefault(s.getId(), 0L),
            securityCounts.getOrDefault(s.getFile().getId(), 0L),
            overridesMap.getOrDefault(s.getId(), Collections.emptyList()),
            withInsights.contains(s.getId())))
        .collect(Collectors.toList());
  }

  public NetworkSnapshotDto addSnapshot(UUID networkId, UUID fileId, List<SubnetOverrideInput> subnetOverrides) {
    NetworkEntity network = networkService.findOrThrow(networkId);

    FileEntity file =
        fileRepository
            .findById(fileId)
            .orElseThrow(() -> new ResourceNotFoundException("File not found: " + fileId));

    if (file.getStatus() != FileStatus.COMPLETED) {
      throw new InvalidFileException(
          "File must be COMPLETED before adding to a network. Current status: " + file.getStatus());
    }

    if (snapshotRepository.findByNetworkIdAndFileId(networkId, fileId).isPresent()) {
      throw new InvalidFileException("File is already part of this network.");
    }

    boolean isFirst = snapshotRepository.countByNetworkId(networkId) == 0;

    NetworkSnapshotEntity snapshot =
        NetworkSnapshotEntity.builder()
            .network(network)
            .file(file)
            .snapshotOrder(0)
            .build();
    snapshot = snapshotRepository.save(snapshot);

    // Save subnet overrides if provided
    if (subnetOverrides != null && !subnetOverrides.isEmpty()) {
      List<SnapshotSubnetOverrideEntity> entities = overrideRows(snapshot, subnetOverrides, savedSpellings(networkId, null));
      subnetOverrideRepository.saveAll(entities);
    }

    // Reorder all snapshots by capture start time
    reorderSnapshots(networkId);

    // Refresh after reorder
    snapshot = snapshotRepository.findById(snapshot.getId()).orElseThrow();

    // Run change detection for the new snapshot and any successor whose predecessor changed
    if (!isFirst) {
      List<NetworkSnapshotEntity> ordered =
          snapshotRepository.findByNetworkIdOrderBySnapshotOrderAsc(networkId);
      int newOrder = snapshot.getSnapshotOrder();
      NetworkSnapshotEntity prev = newOrder > 0 ? ordered.get(newOrder - 1) : null;

      if (prev != null) {
        try {
          changeDetectionService.detectChanges(prev, snapshot);
        } catch (Exception e) {
          log.error(
              "Change detection failed for snapshot {} vs {}: {}",
              snapshot.getId(), prev.getId(), e.getMessage(), e);
        }
      }

      if (newOrder + 1 < ordered.size()) {
        NetworkSnapshotEntity successor = ordered.get(newOrder + 1);
        changeEventRepository.deleteByToSnapshotIdAndChangeTypeNot(successor.getId(), ChangeType.ATTACK_TECHNIQUE_NEW);
        try {
          changeDetectionService.detectChanges(snapshot, successor);
        } catch (Exception e) {
          log.error(
              "Change detection failed for successor snapshot {} vs {}: {}",
              snapshot.getId(), successor.getId(), e.getMessage(), e);
        }
      }
    }

    long changeCount = changeEventRepository.countByToSnapshotId(snapshot.getId());
    long criticalCount = changeEventRepository.countCriticalByToSnapshotId(snapshot.getId());
    List<SnapshotSubnetOverrideDto> overrides = fetchOverrideDtos(snapshot.getId());
    // Detection rules (#925): the network's rules get checked on the new capture.
    events.publishEvent(
        new com.tracepcap.monitor.event.SnapshotMembershipChangedEvent(networkId, fileId, true));
    // ATT&CK techniques new to the network (#1482): recorded and reconciled after commit.
    events.publishEvent(new com.tracepcap.monitor.event.SnapshotChainChangedEvent(networkId));
    return toDto(snapshot, changeCount, criticalCount,
        securitySignalCount(snapshot), overrides);
  }

  public NetworkSnapshotDto patchSnapshot(UUID networkId, UUID snapshotId, PatchSnapshotRequest req) {
    NetworkSnapshotEntity snapshot = snapshotRepository.findForEdit(snapshotId)
        .filter(s -> s.getNetwork().getId().equals(networkId))
        .orElseThrow(() -> new ResourceNotFoundException("Snapshot not found: " + snapshotId));
    StaleEditException.check(snapshot.getEditVersion(), req.getEditVersion(), "capture's details");
    snapshot.setEditVersion(snapshot.getEditVersion() + 1);
    if (req.getContext() != null) snapshot.setContext(req.getContext());
    if (req.getNotes() != null) snapshot.setNotes(req.getNotes());
    snapshot = snapshotRepository.save(snapshot);

    // null = untouched; empty list = clear all; non-empty = replace
    if (req.getSubnetOverrides() != null) {
      // Checked before the old rows go, so a bad CIDR leaves them in place.
      List<SnapshotSubnetOverrideEntity> entities =
          overrideRows(snapshot, req.getSubnetOverrides(), savedSpellings(networkId, snapshotId));
      subnetOverrideRepository.deleteBySnapshotId(snapshotId);
      if (!entities.isEmpty()) {
        subnetOverrideRepository.saveAll(entities);
      }
      // Subnet classification changed — recompute only the transitions involving this
      // snapshot (prev->snapshot and snapshot->successor) rather than the full chain.
      changeEventRepository.deleteByToSnapshotIdAndChangeTypeNot(snapshotId, ChangeType.ATTACK_TECHNIQUE_NEW);
      List<NetworkSnapshotEntity> ordered =
          snapshotRepository.findByNetworkIdOrderBySnapshotOrderAsc(networkId);
      int idx = -1;
      for (int i = 0; i < ordered.size(); i++) {
        if (ordered.get(i).getId().equals(snapshotId)) { idx = i; break; }
      }
      if (idx > 0) {
        try {
          changeDetectionService.detectChanges(ordered.get(idx - 1), snapshot);
        } catch (Exception e) {
          log.error("Change detection failed prev->snapshot {}: {}", snapshotId, e.getMessage(), e);
        }
      }
      if (idx >= 0 && idx + 1 < ordered.size()) {
        NetworkSnapshotEntity successor = ordered.get(idx + 1);
        changeEventRepository.deleteByToSnapshotIdAndChangeTypeNot(successor.getId(), ChangeType.ATTACK_TECHNIQUE_NEW);
        try {
          changeDetectionService.detectChanges(snapshot, successor);
        } catch (Exception e) {
          log.error("Change detection failed snapshot->successor {}: {}", snapshotId, e.getMessage(), e);
        }
      }
      // Subnet labels carry forward transitively, so a change here must cascade to the whole tail
      // (detectChanges above only touches adjacent pairs). Re-carry every transition from here on.
      // Let failures propagate: carryForward runs in this same (class-level @Transactional)
      // transaction, so swallowing a RuntimeException would only surface later as an opaque
      // UnexpectedRollbackException at commit — better to roll back cleanly with the real cause.
      if (idx >= 0) {
        for (int i = idx; i + 1 < ordered.size(); i++) {
          subnetOverrideCarryForwardService.carryForward(
              ordered.get(i).getId(), ordered.get(i + 1).getId());
        }
      }
    }

    long changeCount = changeEventRepository.countByToSnapshotId(snapshotId);
    long criticalCount = changeEventRepository.countCriticalByToSnapshotId(snapshotId);
    List<SnapshotSubnetOverrideDto> overrides = fetchOverrideDtos(snapshotId);
    return toDto(snapshot, changeCount, criticalCount,
        securitySignalCount(snapshot), overrides);
  }

  public void removeSnapshot(UUID networkId, UUID snapshotId) {
    networkService.findOrThrow(networkId);
    NetworkSnapshotEntity removed =
        snapshotRepository
            .findById(snapshotId)
            .filter(s -> s.getNetwork().getId().equals(networkId))
            .orElseThrow(() -> new ResourceNotFoundException("Snapshot not found: " + snapshotId));
    UUID removedFileId = removed.getFile() != null ? removed.getFile().getId() : null;

    snapshotRepository.deleteById(snapshotId);
    // Detection rules (#925): this network's rule matches no longer apply to the capture.
    if (removedFileId != null) {
      events.publishEvent(
          new com.tracepcap.monitor.event.SnapshotMembershipChangedEvent(networkId, removedFileId, false));
    }
    reorderSnapshots(networkId);
    rerunChangeDetectionChain(networkId);
    events.publishEvent(new com.tracepcap.monitor.event.SnapshotChainChangedEvent(networkId));
  }

  /**
   * Brings every network whose snapshot order has gaps back in line, exactly as
   * {@link #removeSnapshot} does after its own delete: renumber, then re-run change detection
   * (#635). Returns the networks it repaired.
   *
   * <p>Called after a file delete has committed (see {@code SnapshotFileDeletionListener}).
   * {@code REQUIRES_NEW} because in an AFTER_COMMIT callback a plain REQUIRED transaction would join
   * the already-completed one, and its writes would never commit.
   */
  @Transactional(propagation = org.springframework.transaction.annotation.Propagation.REQUIRES_NEW)
  public List<UUID> repairNetworksWithSnapshotGaps() {
    List<UUID> networks = snapshotRepository.findNetworkIdsWithSnapshotOrderGaps();
    for (UUID networkId : networks) {
      reorderSnapshots(networkId);
      rerunChangeDetectionChain(networkId);
      events.publishEvent(new com.tracepcap.monitor.event.SnapshotChainChangedEvent(networkId));
      log.info("Repaired snapshot order and change history for network {} after a file delete", networkId);
    }
    return networks;
  }

  // ── Helpers ──────────────────────────────────────────────────────────────────

  /** Renumbers the network's captures by start time; true when any moved. */
  private boolean reorderSnapshots(UUID networkId) {
    List<NetworkSnapshotEntity> ordered =
        snapshotRepository.findOrderedByStartTime(networkId);
    boolean moved = false;
    for (int i = 0; i < ordered.size(); i++) {
      NetworkSnapshotEntity s = ordered.get(i);
      if (s.getSnapshotOrder() != i) {
        s.setSnapshotOrder(i);
        snapshotRepository.save(s);
        moved = true;
      }
    }
    return moved;
  }

  /**
   * Sets a capture's start time by hand (#359), or with null goes back to its own. The network's
   * captures are put back in time order; when that moves any, its changes are worked out again
   * along the new order, as after a removal.
   */
  @Transactional
  public NetworkSnapshotDto setStartTime(UUID networkId, UUID snapshotId, java.time.Instant startTime) {
    networkService.findOrThrow(networkId);
    NetworkSnapshotEntity snapshot =
        snapshotRepository
            .findById(snapshotId)
            .filter(s -> s.getNetwork().getId().equals(networkId))
            .orElseThrow(() -> new ResourceNotFoundException("Snapshot not found: " + snapshotId));
    snapshot.setStartTimeOverride(startTime == null ? null : com.tracepcap.common.time.ServerTime.of(startTime));
    snapshot.setEditVersion(snapshot.getEditVersion() + 1);
    snapshotRepository.saveAndFlush(snapshot);
    if (reorderSnapshots(networkId)) {
      rerunChangeDetectionChain(networkId);
      events.publishEvent(new com.tracepcap.monitor.event.SnapshotChainChangedEvent(networkId));
    }
    NetworkSnapshotEntity saved = snapshotRepository.findById(snapshotId).orElseThrow();
    return toDto(saved, changeEventRepository.countByToSnapshotId(snapshotId),
        changeEventRepository.countCriticalByToSnapshotId(snapshotId), securitySignalCount(saved),
        fetchOverrideDtos(snapshotId));
  }

  private void rerunChangeDetectionChain(UUID networkId) {
    // An analyst's triage outlives the rework: a change that comes back the same (the same
    // capture, kind and thing) keeps its review and notes (#359).
    Map<String, Object[]> kept = new java.util.HashMap<>();
    for (NetworkChangeEventEntity e : changeEventRepository.findByNetworkIdOrderByDetectedAtDesc(networkId)) {
      if (!RECONCILED_BY_JOBS.contains(e.getChangeType()) && (e.isReviewed() || e.getNotes() != null)) {
        kept.putIfAbsent(triageKey(e), new Object[] {e.isReviewed(), e.getNotes()});
      }
    }
    changeEventRepository.deleteByNetworkIdAndChangeTypeNotIn(networkId, RECONCILED_BY_JOBS);

    List<NetworkSnapshotEntity> ordered =
        snapshotRepository.findByNetworkIdOrderBySnapshotOrderAsc(networkId);
    if (ordered.size() < 2) return;

    for (int i = 1; i < ordered.size(); i++) {
      try {
        changeDetectionService.detectChanges(ordered.get(i - 1), ordered.get(i));
      } catch (Exception e) {
        log.error(
            "Change detection failed between snapshots {} and {}: {}",
            ordered.get(i - 1).getId(), ordered.get(i).getId(), e.getMessage(), e);
      }
    }
    if (kept.isEmpty()) return;
    for (NetworkChangeEventEntity e : changeEventRepository.findByNetworkIdOrderByDetectedAtDesc(networkId)) {
      Object[] was = kept.get(triageKey(e));
      if (was == null) continue;
      e.setReviewed((Boolean) was[0]);
      e.setNotes((String) was[1]);
      changeEventRepository.save(e);
    }
  }

  /**
   * Change kinds a job keeps, not change detection: after a {@code SnapshotChainChangedEvent} their
   * stores bring them up to date in place, reviews and all, so the rework leaves them be.
   */
  private static final java.util.EnumSet<ChangeType> RECONCILED_BY_JOBS = java.util.EnumSet.of(
      ChangeType.ATTACK_TECHNIQUE_NEW, ChangeType.ARTIFACT_NEW, ChangeType.ARTIFACTS_NEW,
      ChangeType.VOLUME_SPIKE);

  /** What makes two change events the same change: the capture it came with, its kind, its thing. */
  private static String triageKey(NetworkChangeEventEntity e) {
    return (e.getToSnapshot() == null ? "" : e.getToSnapshot().getId()) + "|" + e.getChangeType()
        + "|" + e.getEntityType() + "|" + e.getEntityKey();
  }

  private List<SnapshotSubnetOverrideDto> fetchOverrideDtos(UUID snapshotId) {
    return subnetOverrideRepository.findBySnapshotId(snapshotId).stream()
        .map(this::toOverrideDto)
        .collect(Collectors.toList());
  }

  /**
   * A snapshot's subnet overrides as rows. A CIDR spelled exactly as a subnet label or this
   * snapshot's override is stored keeps that text ({@link Cidr#asSaved}), inherited or not, so a
   * label for a subnet left in an old spelling attaches to it. Anything new is written as a subnet label writes it
   * ({@link Cidr#normalise}). A bad CIDR, or two rows naming one network, is a 400 on that
   * field: nothing is dropped silently.
   */
  private static List<SnapshotSubnetOverrideEntity> overrideRows(
      NetworkSnapshotEntity snapshot, List<SubnetOverrideInput> overrides, java.util.Set<String> saved) {
    Map<String, SnapshotSubnetOverrideEntity> byCidr = new LinkedHashMap<>();
    Map<String, Integer> firstIndex = new java.util.HashMap<>();
    for (int i = 0; i < overrides.size(); i++) {
      SubnetOverrideInput o = overrides.get(i);
      String field = "subnetOverrides[" + i + "].cidr";
      String cidr;
      try {
        cidr = Cidr.asSaved(o.getCidr(), saved, Cidr::normalise);
      } catch (IllegalArgumentException e) {
        throw new FieldValidationException(e.getMessage(), Map.of(field, e.getMessage()));
      }
      Integer earlier = firstIndex.putIfAbsent(cidr, i);
      if (earlier != null) {
        String msg = "Two overrides name " + cidr + " (rows " + (earlier + 1) + " and " + (i + 1) + "): keep one";
        throw new FieldValidationException(msg, Map.of(field, msg));
      }
      byCidr.put(cidr, SnapshotSubnetOverrideEntity.builder()
          .snapshot(snapshot)
          .cidr(cidr)
          .label(o.getLabel())
          .description(o.getDescription())
          .inherited(o.isInherited())
          .build());
    }
    return new ArrayList<>(byCidr.values());
  }

  /** The spellings a snapshot's overrides may keep: the network's subnet labels and its own rows. */
  private java.util.Set<String> savedSpellings(UUID networkId, UUID snapshotId) {
    java.util.Set<String> saved = new java.util.HashSet<>();
    com.tracepcap.common.net.SavedSubnetCidrs subnets = savedSubnets.getIfAvailable();
    if (subnets != null) saved.addAll(subnets.forNetwork(networkId));
    if (snapshotId != null) {
      subnetOverrideRepository.findBySnapshotId(snapshotId).forEach(o -> saved.add(o.getCidr()));
    }
    return saved;
  }

  private SnapshotSubnetOverrideDto toOverrideDto(SnapshotSubnetOverrideEntity o) {
    return SnapshotSubnetOverrideDto.builder()
        .id(o.getId())
        .cidr(o.getCidr())
        .label(o.getLabel())
        .description(o.getDescription())
        .inherited(o.isInherited())
        .build();
  }

  NetworkSnapshotDto toDto(NetworkSnapshotEntity s, long changeCount, long criticalCount,
      long securitySignalCount, List<SnapshotSubnetOverrideDto> overrides) {
    return toDto(s, changeCount, criticalCount, securitySignalCount, overrides,
        insightPresence.snapshotHasInsights(s.getId()));
  }

  NetworkSnapshotDto toDto(NetworkSnapshotEntity s, long changeCount, long criticalCount,
      long securitySignalCount, List<SnapshotSubnetOverrideDto> overrides, boolean hasInsights) {
    return NetworkSnapshotDto.builder()
        .id(s.getId())
        .editVersion(s.getEditVersion())
        .networkId(s.getNetwork().getId())
        .fileId(s.getFile().getId())
        .fileName(s.getFile().getFileName())
        .snapshotOrder(s.getSnapshotOrder())
        .startTime(s.effectiveStartTime())
        .endTime(s.effectiveEndTime())
        .startTimeOverridden(s.getStartTimeOverride() != null)
        .capturedStartTime(s.getFile().getStartTime())
        .packetCount(s.getFile().getPacketCount())
        .totalBytes(s.getFile().getTotalBytes())
        .changeCount(changeCount)
        .criticalCount(criticalCount)
        .securitySignalCount(securitySignalCount)
        .context(s.getContext())
        .notes(s.getNotes())
        .hasInsights(hasInsights)
        .addedAt(s.getAddedAt())
        .subnetOverrides(overrides)
        .build();
  }

  /** Distinct security-signal count for a snapshot, as seen in its network (0 if none). */
  private long securitySignalCount(NetworkSnapshotEntity snapshot) {
    UUID fileId = snapshot.getFile().getId();
    return securitySignalCounts(snapshot.getNetwork().getId(), List.of(fileId)).getOrDefault(fileId, 0L);
  }

  /**
   * Batched fileId → distinct security-signal count, as seen in the network (#925): the stored
   * signals, minus the global rules this network suppresses, plus the network's own rules that
   * matched. Files with no signals are absent from the map.
   */
  private Map<UUID, Long> securitySignalCounts(UUID networkId, List<UUID> fileIds) {
    if (fileIds.isEmpty()) return Map.of();
    Map<UUID, Long> base = conversationLookup.securitySignalCounts(fileIds);
    Set<String> suppressed = networkRuleOverlay.suppressedNames(networkId);
    Map<UUID, Set<String>> networkNames = networkRuleOverlay.matchedNamesByFile(networkId, fileIds);
    if (suppressed.isEmpty() && networkNames.isEmpty()) return base;
    Map<UUID, Set<String>> stored = conversationLookup.customSignatureNames(fileIds);
    Map<UUID, Long> out = new java.util.HashMap<>();
    for (UUID fileId : fileIds) {
      long n =
          adjustedCount(
              base.getOrDefault(fileId, 0L),
              stored.getOrDefault(fileId, Set.of()),
              suppressed,
              networkNames.getOrDefault(fileId, Set.of()));
      if (n > 0) out.put(fileId, n);
    }
    return out;
  }

  /**
   * The custom-rule part of a count, recomputed for a network: {@code base} counts each stored rule
   * name once; drop the suppressed ones, and add network rule names not already counted.
   */
  static long adjustedCount(long base, Set<String> stored, Set<String> suppressed, Set<String> networkNames) {
    Set<String> visible = new java.util.HashSet<>(stored);
    visible.removeAll(suppressed);
    long removed = stored.size() - visible.size();
    long added = networkNames.stream().filter(n -> !visible.contains(n)).count();
    return Math.max(0, base - removed + added);
  }
}
