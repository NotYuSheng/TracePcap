package com.tracepcap.extraction.service.scan;

import com.tracepcap.extraction.service.MalwareHashList;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Checks a file's SHA-256 against the offline known-malware list (#1488). Needs no bytes and never
 * reaches the network — it's the cheapest, most authoritative scanner, so a hit here is final.
 */
@Component
@Order(0)
@RequiredArgsConstructor
public class HashListScanner implements FileScanner {

  private final MalwareHashList hashList;

  @Override
  public String name() {
    return "hash-list";
  }

  @Override
  public boolean enabled() {
    return hashList.enabled();
  }

  @Override
  public String fingerprint() {
    return hashList.fingerprint();
  }

  @Override
  public ScanResult scan(String sha256, byte[] data) {
    Optional<String> family = hashList.lookup(sha256);
    if (family.isEmpty()) {
      // A loaded list that didn't match is a genuine "clean" opinion; no list means no opinion.
      return hashList.enabled() ? ScanResult.clean() : ScanResult.unknown();
    }
    String f = family.get();
    return ScanResult.malicious(f.isBlank() ? "Known-malware hash" : "Known malware: " + f);
  }
}
