package com.tracepcap.networkmap;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.LocalDateTime;
import java.util.UUID;

/** Named arrangements of a capture's network map (#1685): the request and what's returned. */
public final class NetworkMapArrangement {

  private NetworkMapArrangement() {}

  /** Save {@code edits} (the map as it is on screen) under {@code name}; the same name replaces it. */
  public record SaveRequest(
      @NotBlank @Size(max = 120) String name, @NotNull @Valid NetworkMapEdits edits) {}

  /**
   * One saved arrangement: what it holds in counts for the list, and its edits when asked for one.
   */
  public record Dto(
      UUID id,
      String name,
      LocalDateTime savedAt,
      String savedBy,
      int groups,
      int placements,
      int notes,
      NetworkMapEdits edits) {

    static Dto of(NetworkMapArrangementEntity e, boolean withEdits) {
      NetworkMapEdits x = e.getEdits() == null ? NetworkMapEdits.empty() : e.getEdits();
      return new Dto(e.getId(), e.getName(), e.getSavedAt(), e.getSavedBy(), x.groups().size(),
          x.placements().size(), x.notes().size(), withEdits ? x : null);
    }
  }
}
