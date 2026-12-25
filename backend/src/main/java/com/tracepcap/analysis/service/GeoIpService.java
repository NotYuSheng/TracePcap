package com.tracepcap.analysis.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.maxmind.db.CHMCache;
import com.maxmind.geoip2.DatabaseReader;
import com.maxmind.geoip2.model.CityResponse;
import com.tracepcap.analysis.entity.IpGeoInfoEntity;
import com.tracepcap.common.net.IpLocality;
import com.tracepcap.analysis.repository.IpGeoInfoRepository;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.io.File;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Enriches external (non-RFC1918) IP addresses with geo and ASN information.
 *
 * <p>Lookup strategy (per cache miss):
 * <ol>
 *   <li>If internet is reachable: query <b>ipinfo.io</b> (free, no key, includes ASN/org).
 *   <li>Otherwise: query the bundled <b>DB-IP Lite MMDB</b> (offline fallback).
 * </ol>
 *
 * <p>The source of each result ("ipinfo" or "mmdb") is stored in {@code ip_geo_cache.geo_source}
 * so the frontend can communicate accuracy context to the user.
 *
 * <p>Results are cached permanently; stale entries (older than {@code CACHE_TTL_DAYS}) are
 * re-looked up when the MMDB is available.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class GeoIpService {

  @Value("${tracepcap.geo.enabled:true}")
  private boolean geoEnabled;

  @Value("${tracepcap.geo.mmdb-path:}")
  private String mmdbPathOverride;

  /** A DB-IP ASN Lite MMDB to read instead of the bundled one (owner of an address, offline). */
  @Value("${tracepcap.geo.asn-mmdb-path:}")
  private String asnMmdbPathOverride;

  /**
   * When true, all outbound egress (the connectivity probe and ipinfo.io lookups) is suppressed
   * and geo is resolved exclusively from the bundled MMDB. For strict air-gapped or
   * egress-monitored deployments. Default false.
   */
  @Value("${tracepcap.geo.force-offline:true}")
  private boolean forceOffline;

  private final IpGeoInfoRepository geoInfoRepository;
  private final ObjectMapper objectMapper;

  private DatabaseReader dbReader;

  /** DB-IP ASN Lite: who owns an address (ASN and org) with no outbound call; null if absent. */
  private DatabaseReader asnReader;

  /** When the ASN database file was written (UTC): lookups cached after it already used it. */
  private LocalDateTime asnDatabaseSince;

  /** How long before a cached entry is considered stale and re-looked up. */
  private static final int CACHE_TTL_DAYS = 30;

  /** ipinfo.io base URL — free tier, no key required for basic fields. */
  private static final String IPINFO_URL = "https://ipinfo.io/%s/json";

  /** Connectivity probe URL — lightweight HEAD request to check internet access. */
  private static final String PROBE_URL = "https://ipinfo.io";

  private static final int CONNECT_TIMEOUT_MS = 3_000;
  private static final int READ_TIMEOUT_MS = 5_000;

  /** Cached connectivity state — checked once per lookup batch. */
  private volatile Boolean onlineCache = null;
  private volatile long onlineCheckedAt = 0;
  private static final long ONLINE_CHECK_TTL_MS = 60_000; // re-check every 60s

  private static final Pattern MAC_PATTERN =
      Pattern.compile("([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}");

  public record GeoResult(
      String country, String countryCode, String asn, String org,
      String region, String city, Double lat, Double lon, String geoSource) {}

  @PostConstruct
  void init() {
    if (!geoEnabled) {
      log.info("GeoIP enrichment disabled via tracepcap.geo.enabled=false");
      return;
    }
    if (forceOffline) {
      log.info("GeoIP force-offline mode enabled (tracepcap.geo.force-offline=true) — "
          + "no ipinfo.io egress will be attempted; resolving from bundled MMDB only");
    }
    this.dbReader = tryOpenMmdb();
    if (dbReader == null) {
      log.warn("No GeoIP MMDB file found — offline fallback unavailable. "
          + "Bundle a DB-IP Lite MMDB at /app/geoip/dbip-city-lite.mmdb.");
    } else {
      log.info("GeoIP MMDB loaded successfully (offline fallback ready)");
    }
    this.asnReader = tryOpen(asnMmdbPathOverride, "dbip-asn-lite.mmdb");
    if (asnReader == null) {
      log.info("No ASN MMDB found — offline lookups give no ASN/org. "
          + "Bundle a DB-IP ASN Lite MMDB at /app/geoip/dbip-asn-lite.mmdb.");
    }
  }

  @PreDestroy
  void close() {
    for (DatabaseReader r : new DatabaseReader[] {dbReader, asnReader}) {
      if (r == null) continue;
      try { r.close(); } catch (Exception e) {
        log.warn("Failed to close GeoIP MMDB reader: {}", e.getMessage());
      }
    }
  }

  // ── Public API ─────────────────────────────────────────────────────────────

  /**
   * Caches every external address here that isn't cached and fresh already, and returns nothing:
   * for callers that read the cache afterwards ({@code GeoOrgLookup}). Reads only which addresses
   * are fresh, not their entries, and writes a batch at a time, so a scan capture's 200k addresses
   * hold no entities in the session ({@link #lookupExternal} returns them all).
   */
  public void warm(java.util.Collection<String> ips) {
    if (!geoEnabled || ips == null || ips.isEmpty()) return;
    List<String> external = ips.stream().filter(ip -> !shouldSkipLookup(ip)).distinct().toList();
    if (external.isEmpty()) return;
    LocalDateTime since = LocalDateTime.now().minusDays(CACHE_TTL_DAYS);
    Set<String> fresh = new HashSet<>(com.tracepcap.common.db.InBatches.of(
        external, batch -> geoInfoRepository.findFreshIps(batch, since)));
    Boolean online = null;
    List<IpGeoInfoEntity> toSave = new ArrayList<>();
    for (String ip : external) {
      if (fresh.contains(ip)) continue;
      if (online == null) online = isOnline();
      GeoResult r = online ? lookupFromIpInfo(ip) : null;
      if (r == null) r = lookupFromMmdb(ip);
      if (r == null) continue;
      toSave.add(buildEntity(ip, r));
      if (toSave.size() == WARM_BATCH) {
        geoInfoRepository.upsertAll(toSave);
        toSave.clear();
      }
    }
    geoInfoRepository.upsertAll(toSave);
  }

  private static final int WARM_BATCH = 1_000;

  /**
   * Returns geo results for all external IPs in the given set.
   * Private/loopback/link-local addresses are silently skipped.
   */
  public Map<String, GeoResult> lookupExternal(Set<String> ips) {
    if (!geoEnabled || ips == null || ips.isEmpty()) return Map.of();

    List<String> external = ips.stream().filter(ip -> !shouldSkipLookup(ip)).collect(Collectors.toList());
    if (external.isEmpty()) return Map.of();

    Map<String, GeoResult> result = new HashMap<>();
    Set<String> cachedIps = new HashSet<>();
    List<IpGeoInfoEntity> toRefresh = new ArrayList<>();

    LocalDateTime staleThreshold = LocalDateTime.now().minusDays(CACHE_TTL_DAYS);
    for (IpGeoInfoEntity e : geoInfoRepository.findByIps(external)) {
      boolean incomplete = e.getLat() == null && e.getCountryCode() != null;
      boolean stale = e.getLookedUpAt() != null && e.getLookedUpAt().isBefore(staleThreshold);
      if (incomplete || stale) {
        toRefresh.add(e);
      } else {
        result.put(e.getIp(), entityToResult(e));
        cachedIps.add(e.getIp());
      }
    }

    // Re-lookup stale/incomplete entries
    if (!toRefresh.isEmpty()) {
      boolean online = isOnline();
      for (IpGeoInfoEntity entity : toRefresh) {
        GeoResult r = online ? lookupFromIpInfo(entity.getIp()) : null;
        if (r == null) r = lookupFromMmdb(entity.getIp());
        if (r != null) {
          updateEntity(entity, r);
          result.put(entity.getIp(), r);
        } else {
          result.put(entity.getIp(), entityToResult(entity));
        }
        cachedIps.add(entity.getIp());
      }
      geoInfoRepository.upsertAll(toRefresh);
    }

    // Look up cache misses
    List<String> misses = external.stream()
        .filter(ip -> !cachedIps.contains(ip))
        .collect(Collectors.toList());
    if (!misses.isEmpty()) {
      boolean online = isOnline();
      List<IpGeoInfoEntity> toSave = new ArrayList<>();
      for (String ip : misses) {
        GeoResult r = online ? lookupFromIpInfo(ip) : null;
        if (r == null) r = lookupFromMmdb(ip);
        if (r != null) {
          result.put(ip, r);
          toSave.add(buildEntity(ip, r));
        }
      }
      // Upsert, not insert: another analysis may cache the same IP at the same time (see upsertAll).
      geoInfoRepository.upsertAll(toSave);
    }

    return result;
  }

  /** Returns the current geo source being used: "ipinfo" if online, "mmdb" if offline. */
  public String currentSource() {
    return isOnline() ? "ipinfo" : "mmdb";
  }

  // ── ipinfo.io lookup ───────────────────────────────────────────────────────

  private GeoResult lookupFromIpInfo(String ip) {
    try {
      URL url = java.net.URI.create(String.format(IPINFO_URL, ip)).toURL();
      HttpURLConnection conn = (HttpURLConnection) url.openConnection();
      conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
      conn.setReadTimeout(READ_TIMEOUT_MS);
      conn.setRequestProperty("Accept", "application/json");

      if (conn.getResponseCode() != 200) return null;

      JsonNode node;
      try (InputStream is = conn.getInputStream()) {
        node = objectMapper.readTree(is);
      }

      // ipinfo returns "bogon: true" for private IPs — shouldn't happen but guard anyway
      if (node.has("bogon") && node.get("bogon").asBoolean()) return null;

      String countryCode = textOrNull(node, "country");
      String city        = textOrNull(node, "city");
      String region      = textOrNull(node, "region");
      String org         = textOrNull(node, "org"); // e.g. "AS8075 Microsoft Corporation"
      String asn         = null;
      String orgName     = org;

      // org field is "AS#### OrgName" — split into ASN and name
      if (org != null && org.startsWith("AS")) {
        int space = org.indexOf(' ');
        if (space > 0) {
          asn     = org.substring(0, space);
          orgName = org.substring(space + 1);
        }
      }

      // loc is "lat,lon"
      Double lat = null, lon = null;
      String loc = textOrNull(node, "loc");
      if (loc != null && loc.contains(",")) {
        String[] parts = loc.split(",", 2);
        try { lat = Double.parseDouble(parts[0]); lon = Double.parseDouble(parts[1]); }
        catch (NumberFormatException ignored) {}
      }

      // Resolve country name from code
      String country = countryCode != null
          ? new java.util.Locale("", countryCode).getDisplayCountry(java.util.Locale.ENGLISH)
          : null;

      return new GeoResult(country, countryCode, asn, orgName, region, city, lat, lon, "ipinfo");
    } catch (Exception e) {
      log.debug("ipinfo.io lookup failed for {}: {}", ip, e.getMessage());
      return null;
    }
  }

  // ── MMDB lookup ────────────────────────────────────────────────────────────

  private GeoResult lookupFromMmdb(String ip) {
    if (dbReader == null) return null;
    try {
      // From the literal's bytes: getByName on anything else (a MAC endpoint) is a DNS lookup.
      byte[] bytes = com.tracepcap.common.net.Cidr.addressBytes(ip);
      if (bytes == null) return null;
      InetAddress addr = InetAddress.getByAddress(bytes);
      CityResponse resp = dbReader.city(addr);

      String countryCode = resp.getCountry() != null ? resp.getCountry().getIsoCode() : null;
      String country     = resp.getCountry() != null ? resp.getCountry().getName() : null;
      String region      = resp.getMostSpecificSubdivision() != null
          ? resp.getMostSpecificSubdivision().getName() : null;
      String city        = resp.getCity() != null ? resp.getCity().getName() : null;
      Double lat         = resp.getLocation() != null ? resp.getLocation().getLatitude() : null;
      Double lon         = resp.getLocation() != null ? resp.getLocation().getLongitude() : null;

      String[] owner = ownerFromMmdb(addr);
      return new GeoResult(country, countryCode, owner[0], owner[1], region, city, lat, lon, "mmdb");
    } catch (com.maxmind.geoip2.exception.AddressNotFoundException e) {
      return new GeoResult(null, null, null, null, null, null, null, null, "mmdb");
    } catch (Exception e) {
      log.warn("MMDB lookup failed for {}: {}", ip, e.getMessage());
      return null;
    }
  }

  /**
   * When the loaded ASN database was written; an offline lookup cached before then had no owner
   * database to ask. Null when none is loaded.
   */
  public LocalDateTime ownerDatabaseSince() {
    return asnReader == null ? null : asnDatabaseSince;
  }

  /** Whether the offline ASN database is loaded, so {@link #ownerOf} can answer. */
  public boolean hasOwnerDatabase() {
    return asnReader != null;
  }

  /**
   * {ASN, org} for an address from the offline ASN database, with no outbound call; null when it
   * isn't loaded, the address isn't a literal, or the database has no entry.
   */
  public String[] ownerOf(String ip) {
    if (asnReader == null) return null;
    byte[] bytes = com.tracepcap.common.net.Cidr.addressBytes(ip);
    if (bytes == null) return null;
    try {
      String[] owner = ownerFromMmdb(InetAddress.getByAddress(bytes));
      return owner[0] == null && owner[1] == null ? null : owner;
    } catch (java.net.UnknownHostException e) {
      return null;
    }
  }

  /** {ASN ("AS16509"), org} from the ASN MMDB; both null when it is absent or has no entry. */
  private String[] ownerFromMmdb(InetAddress addr) {
    if (asnReader == null) return new String[2];
    try {
      com.maxmind.geoip2.model.AsnResponse a = asnReader.asn(addr);
      Long number = a.getAutonomousSystemNumber();
      String org = a.getAutonomousSystemOrganization();
      return new String[] {
        number != null ? "AS" + number : null, org != null && !org.isBlank() ? org : null
      };
    } catch (com.maxmind.geoip2.exception.AddressNotFoundException e) {
      return new String[2];
    } catch (Exception e) {
      log.debug("ASN MMDB lookup failed for {}: {}", addr, e.getMessage());
      return new String[2];
    }
  }

  // ── Connectivity check ─────────────────────────────────────────────────────

  private boolean isOnline() {
    // Suppress the connectivity probe entirely — no egress ever attempted — when GeoIP is
    // disabled or force-offline is set.
    if (!geoEnabled || forceOffline) return false;
    long now = System.currentTimeMillis();
    if (onlineCache != null && (now - onlineCheckedAt) < ONLINE_CHECK_TTL_MS) {
      return onlineCache;
    }
    boolean reachable = false;
    HttpURLConnection conn = null;
    try {
      conn = (HttpURLConnection) java.net.URI.create(PROBE_URL).toURL().openConnection();
      conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
      conn.setReadTimeout(CONNECT_TIMEOUT_MS);
      conn.setRequestMethod("HEAD");
      reachable = conn.getResponseCode() < 400;
    } catch (Exception ignored) {
    } finally {
      if (conn != null) conn.disconnect();
    }
    onlineCache = reachable;
    onlineCheckedAt = now;
    log.debug("Internet connectivity check: {}", reachable ? "online (ipinfo.io)" : "offline (MMDB)");
    return reachable;
  }

  // ── Helpers ────────────────────────────────────────────────────────────────

  private GeoResult entityToResult(IpGeoInfoEntity e) {
    return new GeoResult(e.getCountry(), e.getCountryCode(), e.getAsn(), e.getOrg(),
        e.getRegion(), e.getCity(), e.getLat(), e.getLon(),
        e.getGeoSource() != null ? e.getGeoSource() : "mmdb");
  }

  private void updateEntity(IpGeoInfoEntity entity, GeoResult r) {
    entity.setCountry(r.country());
    entity.setCountryCode(r.countryCode());
    entity.setAsn(r.asn());
    entity.setOrg(r.org());
    entity.setRegion(r.region());
    entity.setCity(r.city());
    entity.setLat(r.lat());
    entity.setLon(r.lon());
    entity.setGeoSource(r.geoSource());
  }

  private IpGeoInfoEntity buildEntity(String ip, GeoResult r) {
    return IpGeoInfoEntity.builder()
        .ip(ip)
        .country(r.country())
        .countryCode(r.countryCode())
        .asn(r.asn())
        .org(r.org())
        .region(r.region())
        .city(r.city())
        .lat(r.lat())
        .lon(r.lon())
        .geoSource(r.geoSource())
        .lookedUpAt(LocalDateTime.now())
        .build();
  }

  private static String textOrNull(JsonNode node, String field) {
    JsonNode n = node.get(field);
    return (n != null && !n.isNull() && !n.asText().isBlank()) ? n.asText() : null;
  }

  private DatabaseReader tryOpenMmdb() {
    if (mmdbPathOverride != null && !mmdbPathOverride.isBlank()) {
      File f = new File(mmdbPathOverride);
      if (f.exists()) return openFile(f);
      log.warn("tracepcap.geo.mmdb-path={} not found", mmdbPathOverride);
    }
    File dockerFile = new File("/app/geoip/dbip-city-lite.mmdb");
    if (dockerFile.exists()) return openFile(dockerFile);
    try (InputStream is = getClass().getClassLoader().getResourceAsStream("geoip/dbip-city-lite.mmdb")) {
      if (is != null) {
        Path tmp = Files.createTempFile("dbip", ".mmdb");
        tmp.toFile().deleteOnExit();
        Files.copy(is, tmp, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        return openFile(tmp.toFile());
      }
    } catch (Exception e) {
      log.debug("Classpath MMDB load failed: {}", e.getMessage());
    }
    return null;
  }

  /** An MMDB from the override path, else the image's /app/geoip/{name}; null if neither. */
  private DatabaseReader tryOpen(String override, String name) {
    File f = null;
    if (override != null && !override.isBlank()) {
      File o = new File(override);
      if (o.exists()) f = o;
      else log.warn("GeoIP MMDB override {} not found", override);
    }
    if (f == null) {
      File bundled = new File("/app/geoip/" + name);
      if (bundled.exists()) f = bundled;
    }
    if (f == null) return null;
    asnDatabaseSince = com.tracepcap.common.time.ServerTime.of(java.time.Instant.ofEpochMilli(f.lastModified()));
    return openFile(f);
  }

  private DatabaseReader openFile(File f) {
    try {
      return new DatabaseReader.Builder(f).withCache(new CHMCache()).build();
    } catch (Exception e) {
      log.warn("Failed to open GeoIP MMDB {}: {}", f, e.getMessage());
      return null;
    }
  }

  /**
   * Whether to skip geo enrichment for this token (#733).
   *
   * <p>Named for the question it answers, not the shape it tests. It was called {@code isPrivate}
   * and was the fifth implementation of "is this address local" — but it never was that predicate:
   * it answers {@code true} for {@code null} and for MAC addresses, which are not private
   * addresses, they are things there is no point looking up. Sharing a name with the range test
   * while disagreeing with it on those inputs is what made the duplication invisible.
   *
   * <p>The range test now delegates to {@link IpLocality}, which fixes two defects the local copy
   * had: {@code startsWith("fe80")} matched only that one hextet rather than {@code fe80::/10}, so
   * {@code feb0::1} was sent to an external lookup; and nothing was lowercased, so {@code FC00::1}
   * was too. Both leaked internal addressing to a third party when online, which is the failure
   * mode that matters here rather than the wasted call.
   */
  static boolean shouldSkipLookup(String ip) {
    // Not "private" — just nothing to look up. Kept here rather than pushed into IpLocality,
    // which answers a question about addresses and should not grow opinions about placeholders.
    if (ip == null || ip.isBlank()) return true;
    // MAC addresses stand in as IPs for non-IP packets.
    if (MAC_PATTERN.matcher(ip.trim()).matches()) return true;
    return IpLocality.isLocal(ip);
  }

}
