package com.tracepcap.knowledge.service;

import com.tracepcap.knowledge.service.IndicatorService.Indicator;
import com.tracepcap.knowledge.service.IndicatorService.Type;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * A capture's indicators (#1489) as a STIX 2.1 bundle, for MISP and OpenCTI, or as CSV, for a block
 * list. Offline: nothing is looked up. Ids are derived from the content (UUIDv5), so exporting the
 * same capture twice gives the same objects and a re-import updates rather than duplicates.
 */
public final class IndicatorFormats {

  private IndicatorFormats() {}

  /** TracePcap's namespace for its STIX ids. */
  private static final UUID NAMESPACE = UUID.fromString("6a1c3f3e-8d0b-4f5a-9a52-2f1d4b7e0c11");
  /**
   * The {@code created} time of the objects shared across captures (the identity, malware,
   * attack-patterns, relationships): fixed, since STIX says an object's {@code created} never
   * changes between its versions; each export only moves {@code modified}.
   */
  static final Instant SHARED_CREATED = Instant.parse("2026-01-01T00:00:00Z");

  private static final DateTimeFormatter STIX_TIME =
      DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

  /**
   * The bundle: TracePcap as the identity, an indicator and a sighting per indicator, the malware
   * families and ATT&amp;CK techniques as malware and attack-patterns, and "indicates" relationships.
   *
   * @param capture the capture's name, said in each sighting
   * @param now the objects' modified time; created is stable (an indicator's first sighting, or
   *     {@link #SHARED_CREATED}), so a re-export is a new version of the same objects
   */
  public static Map<String, Object> stixBundle(UUID fileId, String capture, List<Indicator> indicators, Instant now) {
    String modified = STIX_TIME.format(now);
    String shared = STIX_TIME.format(SHARED_CREATED.isAfter(now) ? now : SHARED_CREATED);
    List<Map<String, Object>> objects = new ArrayList<>();
    String identity = "identity--" + uuid5("identity|TracePcap");
    objects.add(obj("identity", identity, shared, modified, Map.of("name", "TracePcap", "identity_class", "system")));
    Map<String, String> malwareIds = new LinkedHashMap<>();
    Map<String, String> patternIds = new LinkedHashMap<>();
    List<Map<String, Object>> relationships = new ArrayList<>();
    for (Indicator i : indicators) {
      String id = "indicator--" + uuid5("indicator|" + i.type() + "|" + i.value());
      String created = i.firstSeen() != null && !i.firstSeen().isAfter(now) ? STIX_TIME.format(i.firstSeen()) : shared;
      Map<String, Object> ind = new LinkedHashMap<>();
      ind.put("created_by_ref", identity);
      ind.put("name", label(i.type()) + " " + i.value());
      ind.put("description", String.join("; ", i.sources()));
      ind.put("indicator_types", List.of(i.type() == Type.FILE_SHA256 || i.confidence() < 50 ? "anomalous-activity" : "malicious-activity"));
      ind.put("pattern", pattern(i));
      ind.put("pattern_type", "stix");
      ind.put("valid_from", STIX_TIME.format(i.firstSeen() != null ? i.firstSeen() : now));
      ind.put("confidence", i.confidence());
      objects.add(obj("indicator", id, created, modified, ind));

      Map<String, Object> s = new LinkedHashMap<>();
      s.put("created_by_ref", identity);
      s.put("sighting_of_ref", id);
      s.put("where_sighted_refs", List.of(identity));
      if (i.firstSeen() != null) s.put("first_seen", STIX_TIME.format(i.firstSeen()));
      if (i.lastSeen() != null && i.firstSeen() != null && !i.lastSeen().isBefore(i.firstSeen())) {
        s.put("last_seen", STIX_TIME.format(i.lastSeen()));
      }
      s.put("description", "Seen in the capture " + capture + " (" + fileId + ")");
      objects.add(obj("sighting", "sighting--" + uuid5("sighting|" + fileId + "|" + id), created, modified, s));

      for (String family : i.malware()) {
        String m = malwareIds.computeIfAbsent(family, f -> "malware--" + uuid5("malware|" + f));
        relationships.add(relationship(id, m, shared, modified));
      }
      for (String technique : i.techniques()) {
        String p = patternIds.computeIfAbsent(technique, t -> "attack-pattern--" + uuid5("attack-pattern|" + t));
        relationships.add(relationship(id, p, shared, modified));
      }
    }
    malwareIds.forEach((name, id) -> objects.add(obj("malware", id, shared, modified, Map.of("name", name, "is_family", true))));
    patternIds.forEach((technique, id) -> objects.add(obj("attack-pattern", id, shared, modified, Map.of(
        "name", technique,
        "external_references", List.of(Map.of(
            "source_name", "mitre-attack",
            "external_id", technique,
            "url", "https://attack.mitre.org/techniques/" + technique.replace('.', '/') + "/"))))));
    objects.addAll(relationships);
    Map<String, Object> bundle = new LinkedHashMap<>();
    bundle.put("type", "bundle");
    bundle.put("id", "bundle--" + uuid5("bundle|" + fileId + "|" + modified));
    bundle.put("objects", objects);
    return bundle;
  }

  /** The STIX pattern; JA3, JA4 and HASSH have no STIX object, so they use a custom x- one. */
  static String pattern(Indicator i) {
    String v = escape(i.value());
    return switch (i.type()) {
      case IPV4_ADDR -> "[ipv4-addr:value = '" + v + "']";
      case IPV6_ADDR -> "[ipv6-addr:value = '" + v + "']";
      case DOMAIN_NAME -> "[domain-name:value = '" + v + "']";
      case URL -> "[url:value = '" + v + "']";
      case FILE_SHA256 -> "[file:hashes.'SHA-256' = '" + v + "']";
      case JA3 -> "[x-tls-fingerprint:ja3 = '" + v + "']";
      case JA4 -> "[x-tls-fingerprint:ja4 = '" + v + "']";
      case HASSH -> "[x-ssh-fingerprint:hassh = '" + v + "']";
    };
  }

  /** One row per indicator, for a block list or a spreadsheet. */
  public static String csv(List<Indicator> indicators) {
    StringBuilder out = new StringBuilder("type,value,confidence,first_seen,last_seen,malware,techniques,sources\n");
    for (Indicator i : indicators) {
      out.append(String.join(",",
          cell(label(i.type())), cell(i.value()), String.valueOf(i.confidence()),
          cell(i.firstSeen() == null ? "" : STIX_TIME.format(i.firstSeen())),
          cell(i.lastSeen() == null ? "" : STIX_TIME.format(i.lastSeen())),
          cell(String.join(" ", i.malware())), cell(String.join(" ", i.techniques())),
          cell(String.join("; ", i.sources())))).append('\n');
    }
    return out.toString();
  }

  /** The type's short name: "ipv4", "domain", "sha256", "ja3". */
  /**
   * The confidence from which an indicator counts as malicious, as the STIX bundle marks it: below
   * it (a suspected C2, a server name or TLS fingerprint seen with one) is context, not something to
   * alert or block on.
   */
  public static final int MALICIOUS_FROM = 50;

  /**
   * A Zeek Intel framework file (#1698): what a Zeek sensor should flag in intel.log.
   * The malicious addresses, domains, URLs and file hashes; Zeek has no type for JA3, JA4 or HASSH.
   * Tab-separated, with only the base meta fields (source, desc, url), so it loads with no extra
   * scripts. A URL loses its scheme, as Zeek matches it.
   */
  public static String zeekIntel(UUID fileId, String fileName, List<Indicator> indicators) {
    StringBuilder out = new StringBuilder("#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.url\n");
    String source = zeekField("TracePcap: " + (fileName == null ? fileId.toString() : fileName));
    for (Indicator i : indicators) {
      if (i.confidence() < MALICIOUS_FROM) continue;
      String type = switch (i.type()) {
        case IPV4_ADDR, IPV6_ADDR -> "Intel::ADDR";
        case DOMAIN_NAME -> "Intel::DOMAIN";
        case URL -> "Intel::URL";
        case FILE_SHA256 -> "Intel::FILE_HASH";
        default -> null;
      };
      if (type == null) continue;
      String value = i.type() == Type.URL ? i.value().replaceFirst("(?i)^[a-z][a-z0-9+.-]*://", "") : i.value();
      StringBuilder desc = new StringBuilder("confidence ").append(i.confidence());
      if (!i.malware().isEmpty()) desc.append("; ").append(String.join(", ", i.malware()));
      if (!i.sources().isEmpty()) desc.append("; ").append(String.join("; ", i.sources()));
      out.append(zeekField(value)).append('\t').append(type).append('\t').append(source).append('\t')
          .append(zeekField(desc.toString())).append("\t-\n");
    }
    return out.toString();
  }

  /** Which values a block list holds: addresses for a firewall, domains for a DNS filter. */
  public enum BlockListKind { ADDRESSES, DOMAINS }

  /**
   * A plain block list (#1698): one value per line, only the malicious ones. Server names
   * seen on a C2's address stay out, since a CDN address hosts other sites too.
   */
  public static String blockList(List<Indicator> indicators, BlockListKind kind) {
    java.util.Set<String> values = new java.util.LinkedHashSet<>();
    for (Indicator i : indicators) {
      if (i.confidence() < MALICIOUS_FROM) continue;
      boolean wanted = kind == BlockListKind.ADDRESSES
          ? i.type() == Type.IPV4_ADDR || i.type() == Type.IPV6_ADDR
          : i.type() == Type.DOMAIN_NAME;
      if (wanted) values.add(i.value());
    }
    StringBuilder out = new StringBuilder();
    for (String v : values) out.append(v).append('\n');
    return out.toString();
  }

  /** A Zeek field: no tabs or line breaks, and "-" for empty, as Zeek's reader expects. */
  private static String zeekField(String v) {
    if (v == null || v.isBlank()) return "-";
    return v.replaceAll("[\\t\\r\\n]+", " ").strip();
  }

  public static String label(Type t) {
    return switch (t) {
      case IPV4_ADDR -> "ipv4";
      case IPV6_ADDR -> "ipv6";
      case DOMAIN_NAME -> "domain";
      case URL -> "url";
      case FILE_SHA256 -> "sha256";
      case JA3 -> "ja3";
      case JA4 -> "ja4";
      case HASSH -> "hassh";
    };
  }

  /**
   * A CSV cell, quoted when it must be. A value starting with = + - @, a tab or a carriage return
   * gets a leading ' so a spreadsheet won't run it as a formula (OWASP); a script reading the file
   * strips it.
   */
  static String cell(String s) {
    if (s == null) return "";
    String v = !s.isEmpty() && "=+-@\t\r".indexOf(s.charAt(0)) >= 0 ? "'" + s : s;
    return v.contains(",") || v.contains("\"") || v.contains("\n") || v.contains("\r")
        ? "\"" + v.replace("\"", "\"\"") + "\"" : v;
  }

  private static String escape(String s) {
    return s.replace("\\", "\\\\").replace("'", "\\'");
  }

  private static Map<String, Object> obj(
      String type, String id, String created, String modified, Map<String, Object> fields) {
    Map<String, Object> o = new LinkedHashMap<>();
    o.put("type", type);
    o.put("spec_version", "2.1");
    o.put("id", id);
    o.put("created", created);
    o.put("modified", modified);
    o.putAll(fields);
    return o;
  }

  private static Map<String, Object> relationship(String from, String to, String created, String modified) {
    return obj("relationship", "relationship--" + uuid5("indicates|" + from + "|" + to), created, modified, Map.of(
        "relationship_type", "indicates", "source_ref", from, "target_ref", to));
  }

  /** A name-based UUID (version 5, SHA-1) in TracePcap's namespace. */
  static UUID uuid5(String name) {
    try {
      MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
      sha1.update(toBytes(NAMESPACE));
      byte[] h = sha1.digest(name.getBytes(StandardCharsets.UTF_8));
      h[6] = (byte) ((h[6] & 0x0f) | 0x50);
      h[8] = (byte) ((h[8] & 0x3f) | 0x80);
      long msb = 0;
      long lsb = 0;
      for (int i = 0; i < 8; i++) msb = (msb << 8) | (h[i] & 0xff);
      for (int i = 8; i < 16; i++) lsb = (lsb << 8) | (h[i] & 0xff);
      return new UUID(msb, lsb);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  private static byte[] toBytes(UUID u) {
    byte[] b = new byte[16];
    for (int i = 0; i < 8; i++) b[i] = (byte) (u.getMostSignificantBits() >>> (56 - 8 * i));
    for (int i = 0; i < 8; i++) b[8 + i] = (byte) (u.getLeastSignificantBits() >>> (56 - 8 * i));
    return b;
  }

}
