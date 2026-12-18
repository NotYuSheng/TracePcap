package com.tracepcap.analysis.dto;

import java.util.List;
import lombok.Builder;
import lombok.Getter;

/** Encapsulates all filter and sort parameters for the conversations listing endpoint. */
@Getter
@Builder(toBuilder = true)
public class ConversationFilterParams {

  /** Free-text match against srcIp, dstIp, or hostname (case-insensitive contains). */
  private final String ip;

  /** Exact match against srcPort or dstPort. Null = no filter. */
  private final Integer port;

  /** Restrict to conversations whose protocol is in this list. Empty = no filter. */
  private final List<String> protocols;

  /** Restrict to conversations whose tsharkProtocol is in this list. Empty = no filter. */
  private final List<String> l7Protocols;

  /** Restrict to conversations whose appName is in this list. Empty = no filter. */
  private final List<String> apps;

  /** Restrict to conversations whose category is in this list. Empty = no filter. */
  private final List<String> categories;

  /** When true, only conversations that have at least one flow risk are returned. */
  private final Boolean hasRisks;

  /**
   * Restrict to conversations that contain at least one packet with a detected file type in this
   * list. Empty = no filter.
   */
  private final List<String> fileTypes;

  /**
   * Restrict to conversations whose flow_risks array contains at least one of the given risk type
   * strings (OR match). Empty = no filter.
   */
  private final List<String> riskTypes;

  /**
   * Restrict to conversations whose custom_signatures array contains at least one of the given rule
   * name strings (OR match). Empty = no filter.
   */
  private final List<String> customSignatures;

  /**
   * Conversations that also count as matching {@link #customSignatures}: matches of the viewed
   * network's own rules (#925 phase 3), which aren't stored on the conversation. Null = none.
   */
  private final java.util.Set<java.util.UUID> customSignatureMatchIds;

  /**
   * Restrict to conversations whose suricata_alerts array contains at least one of the given alert
   * strings (OR match). Empty = no filter.
   */
  private final List<String> suricataAlerts;

  /**
   * The conversations' alert labels an ATT&CK filter picked (#1480): conversations with any of them.
   * Null = no ATT&CK filter; empty = one was asked for and no alert carries it, so nothing matches.
   */
  private final List<String> attackSignatures;

  /**
   * The rules (sids) the ATT&CK filter picked: a conversation whose recorded alerts include one
   * matches too, which catches a label cut short before its sid. Null with {@link #attackSignatures}
   * null = no ATT&CK filter.
   */
  private final java.util.Set<Long> attackSids;

  /** Your detection rules (by name) whose ATT&CK tag the filter asked for (#1481). */
  private final List<String> attackDetectionRules;

  /**
   * Restrict to conversations that contain at least one packet whose payload includes this byte
   * pattern. Accepts ASCII strings (e.g. {@code GET /admin}) or hex sequences (e.g. {@code
   * 0x474554} or {@code 47 45 54}). Null or blank = no filter.
   */
  private final String payloadContains;

  /**
   * Restrict to conversations where srcIp OR dstIp has a host classification whose deviceType is in
   * this list (OR match). Empty = no filter.
   */
  private final List<String> deviceTypes;

  /**
   * Restrict to conversations where srcIp OR dstIp resolves to one of the given ISO 3166-1 alpha-2
   * country codes (OR match). Empty = no filter.
   */
  private final List<String> countries;

  /**
   * Field to sort by. Accepted values from frontend: {@code srcIp}, {@code dstIp}, {@code packets},
   * {@code bytes}, {@code duration}, {@code startTime}. Null or blank = default DB ordering.
   */
  // ── Directional / range dimensions (#512 slice 6) ──────────────────────────
  // Added so the investigation agent can express its queries through this descriptor instead of
  // building its own Specification over ConversationEntity. Deliberately separate from `ip` and
  // `port` above, which are free-text-contains and either-end matches: overloading those with
  // exact directional semantics would silently change the conversations table's behaviour.

  /** Exact match on the source address. Null = no filter. */
  private final String srcIp;

  /** Exact match on the destination address. Null = no filter. */
  private final String dstIp;

  /**
   * How the TCP connection went (#1233): any of ANSWERED, NO_ANSWER, REJECTED, or UNKNOWN for
   * conversations with no outcome (not TCP, or joined after the SYN). Empty or null = no filter.
   */
  private final List<String> outcomes;

  /** When true, only conversations whose packets arrived in IP fragments (#345). */
  private final Boolean fragmented;

  /** Exact match on the destination port specifically (cf. {@code port}, which matches either). */
  private final Integer dstPort;

  /** Lower bound on a single conversation's totalBytes. Null = no filter. */
  private final Long minBytes;

  /** Upper bound on a single conversation's totalBytes. Null = no filter. */
  private final Long maxBytes;

  /** When true, only conversations carrying TLS certificate details are returned. */
  private final Boolean hasTlsAnomaly;

  /**
   * Only conversations whose source address appears in at least this many conversations in the
   * file — a fan-out filter, evaluated as a grouped subquery rather than in memory.
   */
  private final Integer minFlows;

  /**
   * When true, restricts to conversations with no identified application. Distinct from an empty
   * {@code apps} list, which means "do not filter on application at all".
   */
  private final Boolean appIsNull;

  private final String sortBy;

  /** Sort direction: "asc" (default) or "desc". */
  private final String sortDir;
}
