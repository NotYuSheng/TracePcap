package com.tracepcap.analysis.spi;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Write port for a capture's custom-signature labels (#925 phase 2). The {@code signatures} module
 * owns which rules matched which conversations; this column is the read model every view, filter
 * and report uses, so it's rewritten through here whenever the matches or the rules change.
 */
public interface CustomSignatureStore {

  /**
   * Sets the custom-signature names of every conversation in {@code fileId}: the given names for
   * conversations in {@code byConversation}, none for the rest. Must run inside a transaction.
   */
  void replaceForFile(UUID fileId, Map<UUID, List<String>> byConversation);

  /** A rule's name for a conversation's protocol (#358): the rule, and the name it gives. */
  record ProtocolName(String rule, String name) {}

  /**
   * Sets which conversations in {@code fileId} a rule named the protocol of (#358): each one in
   * {@code byConversation} takes the rule's name, nDPI's kept beside it; every other goes back to
   * nDPI's. Must run inside a transaction.
   */
  void replaceProtocolNames(UUID fileId, Map<UUID, ProtocolName> byConversation);

  /** nDPI's own names for the conversations a rule renamed (#358), so rules match what nDPI saw. */
  Map<UUID, String> ndpiNamesForFile(UUID fileId);
}
