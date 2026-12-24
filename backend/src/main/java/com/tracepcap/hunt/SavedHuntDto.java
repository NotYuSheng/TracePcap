package com.tracepcap.hunt;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.UUID;

/** A saved hunt (#1491): a name, and a hunt to run against any capture. */
public record SavedHuntDto(UUID id, String name, HuntDefinition definition, String createdBy, Instant createdAt,
    Instant updatedAt) {

  /** What saving a hunt takes. */
  public record Request(@NotBlank @Size(max = 200) String name, @NotNull HuntDefinition definition) {}
}
