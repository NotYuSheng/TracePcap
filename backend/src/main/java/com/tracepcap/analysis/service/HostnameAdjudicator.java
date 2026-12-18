package com.tracepcap.analysis.service;

import com.tracepcap.analysis.service.HostnameResolverService.Claim;
import com.tracepcap.analysis.service.HostnameResolverService.ResolvedHostname;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * Picks each IP's display hostname from its recorded claims (#512 slice 4) — the Adjudicate-stage
 * counterpart of {@link HostnameResolverService}'s Extract-stage claim collection. Hosted in
 * {@code analysis} until a dedicated adjudicate module exists: the pipeline consumes the winners,
 * and {@code analysis} must not depend on feature modules (frozen ArchUnit rule).
 *
 * <p>Semantics are identical to the old write-time selection: lowest {@code SOURCE_PRIORITY} wins
 * per IP; the first claim seen wins ties. The difference is that losing claims now survive in
 * {@code hostname_claims}, so identity-conflict scanners (#511) have evidence to work with —
 * contested IPs (more than one distinct name claimed) are counted and logged here.
 */
@Slf4j
@Component
public class HostnameAdjudicator {

  /** Lower value = more authoritative for a host's own identity; the lowest wins per IP. */
  private static final Map<String, Integer> SOURCE_PRIORITY =
      Map.ofEntries(
          Map.entry(HostnameResolverService.SOURCE_MANUAL, 0),
          Map.entry(HostnameResolverService.SOURCE_DHCP, 1),
          Map.entry(HostnameResolverService.SOURCE_MDNS, 2),
          // A network device's configured name, announced on its own link (#1459): the device
          // naming itself, like mDNS, and switches don't forward it, so it can't come from afar.
          Map.entry(HostnameResolverService.SOURCE_LLDP, 2),
          Map.entry(HostnameResolverService.SOURCE_CDP, 2),
          // Poisonable, like NBNS (Responder answers both): ranked with it, not with mDNS.
          Map.entry(HostnameResolverService.SOURCE_LLMNR, 3),
          Map.entry(HostnameResolverService.SOURCE_NBNS, 3),
          Map.entry(HostnameResolverService.SOURCE_NTLM, 3),
          Map.entry(HostnameResolverService.SOURCE_REVERSE_DNS, 4),
          // What a server's certificate says, then what a client asked for: both name the
          // destination as a service, so they only fill in for a host nothing else named (#511).
          Map.entry(HostnameResolverService.SOURCE_TLS_CERT, 5),
          Map.entry(HostnameResolverService.SOURCE_SNI, 6));

  /** The per-IP winners, preserving the old first-seen-wins tie behaviour. */
  public Map<String, ResolvedHostname> adjudicate(Collection<Claim> claims) {
    Map<String, ResolvedHostname> winners = new LinkedHashMap<>();
    Set<String> contested = new LinkedHashSet<>();

    for (Claim claim : claims) {
      ResolvedHostname existing = winners.get(claim.ip());
      if (existing == null) {
        winners.put(claim.ip(), new ResolvedHostname(claim.hostname(), claim.source()));
        continue;
      }
      if (!existing.hostname().equalsIgnoreCase(claim.hostname())) {
        contested.add(claim.ip());
      }
      if (SOURCE_PRIORITY.getOrDefault(existing.source(), Integer.MAX_VALUE)
          <= SOURCE_PRIORITY.getOrDefault(claim.source(), Integer.MAX_VALUE)) {
        continue; // keep the equal-or-better source already recorded
      }
      winners.put(claim.ip(), new ResolvedHostname(claim.hostname(), claim.source()));
    }

    if (!contested.isEmpty()) {
      log.info(
          "Hostname adjudication: {} of {} IP(s) contested (multiple distinct names claimed): {}",
          contested.size(),
          winners.size(),
          contested.stream().limit(5).toList());
    }
    return winners;
  }
}
