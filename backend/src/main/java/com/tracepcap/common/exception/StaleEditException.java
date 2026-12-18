package com.tracepcap.common.exception;

/**
 * Someone else saved the thing being edited since the caller loaded it (#444): 409, with error code
 * {@code STALE_EDIT}, so the client can say so and offer to reload rather than silently overwrite.
 *
 * <p>Each editable row keeps an {@code edit_version} that only people's edits bump, not background
 * work (a capture renumbering snapshots, events being reconciled), so this fires for a real
 * conflicting edit and nothing else. A client that sends no version opts out of the check.
 */
public class StaleEditException extends ConflictException {

  public static final String CODE = "STALE_EDIT";

  public StaleEditException(String what) {
    super("This " + what + " was changed by someone else since you opened it. Reload to see their"
        + " changes, then make yours again.");
  }

  /**
   * Throws when the caller loaded an older version than the stored one; {@code expected} null skips
   * the check. Call it with the row locked, then bump the version, so two saves can't both pass.
   */
  public static void check(long current, Long expected, String what) {
    if (expected != null && expected != current) throw new StaleEditException(what);
  }
}
