package com.tracepcap.networkmap;

import java.time.LocalDateTime;

/** A capture's network map edits, with who last changed them and when (null when never edited). */
public record NetworkMapEditsResponse(
    NetworkMapEdits edits, LocalDateTime updatedAt, String updatedBy, CarriedFrom carriedFrom) {

  public NetworkMapEditsResponse(NetworkMapEdits edits, LocalDateTime updatedAt, String updatedBy) {
    this(edits, updatedAt, updatedBy, null);
  }

  /**
   * Set when this capture has no edits of its own and they come from an earlier snapshot of a
   * monitored network (#649): which one ({@code snapshot}: 1 = the first). The first save makes
   * them this capture's own.
   */
  public record CarriedFrom(java.util.UUID fileId, String fileName, int snapshot) {}
}
