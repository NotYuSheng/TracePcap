package com.tracepcap.analysis.spi;

import java.util.List;
import java.util.UUID;

/**
 * Read port for each host's passive OS guess from its TCP handshakes (#1487). <b>INFERRED</b>: a
 * match against signatures, which a stack can imitate and which age (p0f's predate current systems).
 */
public interface OsFingerprintLookup {

  /**
   * One guess.
   *
   * @param side {@code REQUEST} (from its SYNs, as a client) or {@code RESPONSE} (its SYN-ACKs, as a server)
   * @param osClass {@code win}, {@code unix}, {@code other}, or {@code !} for a tool (Nmap's SYN scan)
   * @param source {@code tracepcap} (current systems) or {@code p0f} (older)
   * @param confidence 0 to 100
   * @param fuzzy matched with the quirks ignored
   * @param signature what its packets showed, in p0f's notation
   * @param matched the signature it matched
   */
  record OsGuess(
      String ip, String side, String name, String flavor, String osClass, boolean generic, String source,
      int confidence, boolean fuzzy, String signature, String matched, int packets) {

    public String label() {
      return flavor == null || flavor.isBlank() ? name : name + " " + flavor;
    }

    public boolean tool() {
      return "!".equals(osClass);
    }
  }

  /** A host's guesses, the most confident first. */
  List<OsGuess> guessesFor(UUID fileId, String ip);

  /** Every host's, for a capture. */
  List<OsGuess> guessesFor(UUID fileId);
}
