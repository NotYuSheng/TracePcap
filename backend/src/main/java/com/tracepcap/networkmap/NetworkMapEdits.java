package com.tracepcap.networkmap;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;

/**
 * An analyst's edits to a capture's network map, stored as one document.
 *
 * @param placements device (graph node id) → the group it was moved to (a group id of the map)
 * @param groups the analyst's own groups, each inside a group of the map
 * @param names group id → the name the analyst gave it (any group, automatic or their own)
 * @param notes group id → the analyst's note on it
 * @param known the devices (graph node ids) on the map when it was last saved (#649): a device not
 *     among them is new since, and is listed for the analyst to place. Empty in older documents,
 *     which list none.
 */
public record NetworkMapEdits(
    @Size(max = 20000) Map<@Size(min = 1, max = 300) String, @Size(min = 1, max = 300) String> placements,
    @Size(max = 500) List<@Valid UserGroup> groups,
    @Size(max = 2000) Map<@Size(min = 1, max = 300) String, @Size(min = 1, max = 120) String> names,
    @Size(max = 2000) Map<@Size(min = 1, max = 300) String, @Size(max = 2000) String> notes,
    @Size(max = 20000) List<@Size(min = 1, max = 300) String> known) {

  /** A group the analyst made: shown as a box inside {@code parentId}'s, for devices to be moved into. */
  public record UserGroup(
      @NotBlank @Pattern(regexp = "user:[A-Za-z0-9-]{1,64}") String id,
      @NotBlank @Size(max = 120) String name,
      @NotBlank @Size(max = 300) String parentId) {}

  public NetworkMapEdits {
    placements = placements == null ? Map.of() : placements;
    groups = groups == null ? List.of() : groups;
    names = names == null ? Map.of() : names;
    notes = notes == null ? Map.of() : notes;
    known = known == null ? List.of() : known;
  }

  public NetworkMapEdits(
      Map<String, String> placements, List<UserGroup> groups, Map<String, String> names, Map<String, String> notes) {
    this(placements, groups, names, notes, List.of());
  }

  public static NetworkMapEdits empty() {
    return new NetworkMapEdits(Map.of(), List.of(), Map.of(), Map.of());
  }

  /** The arrangement alone, for the audit log: the device list is long and says nothing of what changed. */
  public NetworkMapEdits withoutKnown() {
    return new NetworkMapEdits(placements, groups, names, notes);
  }

  /** Whether the analyst arranged anything: which devices it knew of is not an arrangement. */
  public boolean arranged() {
    return !placements.isEmpty() || !groups.isEmpty() || !names.isEmpty() || !notes.isEmpty();
  }
}
