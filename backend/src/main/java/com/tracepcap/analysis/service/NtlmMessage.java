package com.tracepcap.analysis.service;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * An NTLMSSP message read straight from bytes (#1543), for NTLM carried over a protocol tshark
 * doesn't dissect. The format is MS-NLMP: each message starts with {@code NTLMSSP\0}, then a
 * 4-byte little-endian message type. A CHALLENGE (type 2) holds the server's 8-byte challenge at a
 * fixed offset; an AUTHENTICATE (type 3) holds the NT response, user and domain as "security
 * buffers" (length and offset, the payload elsewhere in the message). Only what's needed to build a
 * NetNTLM hash is read, with every offset bounds-checked: the bytes are untrusted.
 */
public record NtlmMessage(int type, String serverChallenge, String ntResponse, String user, String domain) {

  /** NTLMSSP\0, the signature every message starts with. */
  static final byte[] SIGNATURE = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  /** The base64 of that signature's start ("TlRMTVNTUA"), how text protocols carry it. */
  static final String BASE64_MARKER = "TlRMTVNTUA";

  static final int TYPE_CHALLENGE = 2;
  static final int TYPE_AUTHENTICATE = 3;

  /**
   * Every NTLM message found in a packet's bytes: those starting at a raw {@code NTLMSSP\0}
   * signature, and those base64-encoded (text protocols). A packet rarely holds more than one.
   */
  public static List<NtlmMessage> findAll(byte[] payload) {
    List<NtlmMessage> out = new ArrayList<>();
    for (int i = 0; i + SIGNATURE.length <= payload.length; i++) {
      if (matchesSignature(payload, i)) {
        NtlmMessage m = parse(payload, i);
        if (m != null) out.add(m);
      }
    }
    // Only convert to text and scan for the base64 form if its ASCII marker is actually present:
    // a binary carrier never holds it, and this keeps the scan off the hot path for large payloads.
    if (indexOf(payload, BASE64_MARKER_BYTES) >= 0) {
      for (NtlmMessage m : fromBase64(payload)) out.add(m);
    }
    return out;
  }

  private static final byte[] BASE64_MARKER_BYTES = BASE64_MARKER.getBytes(StandardCharsets.US_ASCII);

  /** The first index of {@code needle} in {@code hay}, or -1. */
  private static int indexOf(byte[] hay, byte[] needle) {
    outer:
    for (int i = 0; i + needle.length <= hay.length; i++) {
      for (int k = 0; k < needle.length; k++) if (hay[i + k] != needle[k]) continue outer;
      return i;
    }
    return -1;
  }

  private static boolean matchesSignature(byte[] b, int at) {
    for (int k = 0; k < SIGNATURE.length; k++) if (b[at + k] != SIGNATURE[k]) return false;
    return true;
  }

  /** Base64 tokens whose decoded bytes start with the NTLMSSP signature (text carriers). */
  private static List<NtlmMessage> fromBase64(byte[] payload) {
    List<NtlmMessage> out = new ArrayList<>();
    String text = new String(payload, StandardCharsets.ISO_8859_1);
    int from = 0;
    while (true) {
      int at = text.indexOf(BASE64_MARKER, from);
      if (at < 0) break;
      from = at + BASE64_MARKER.length();
      int end = at;
      while (end < text.length() && isBase64Char(text.charAt(end))) end++;
      while (end < text.length() && text.charAt(end) == '=') end++;
      try {
        byte[] decoded = Base64.getDecoder().decode(text.substring(at, end));
        if (decoded.length >= SIGNATURE.length && matchesSignature(decoded, 0)) {
          NtlmMessage m = parse(decoded, 0);
          if (m != null) out.add(m);
        }
      } catch (IllegalArgumentException ignored) {
        // not valid base64 after all
      }
    }
    return out;
  }

  private static boolean isBase64Char(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
  }

  /** Parse the message that starts at {@code o}; null when it's too short or an unhandled type. */
  private static NtlmMessage parse(byte[] b, int o) {
    if (o + 12 > b.length) return null;
    int type = le32(b, o + 8);
    if (type == TYPE_CHALLENGE) {
      if (o + 32 > b.length) return null;
      return new NtlmMessage(type, hex(b, o + 24, 8), null, null, null);
    }
    if (type == TYPE_AUTHENTICATE) {
      if (o + 44 > b.length) return null;
      String nt = bufferHex(b, o, o + 20);
      String domain = bufferText(b, o, o + 28);
      String user = bufferText(b, o, o + 36);
      if (nt == null || nt.isEmpty()) return null;
      return new NtlmMessage(type, null, nt, user == null ? "" : user, domain == null ? "" : domain);
    }
    return null;
  }

  /** A security buffer's bytes as hex: Len at {@code field}, 4-byte offset at {@code field+4}. */
  private static String bufferHex(byte[] b, int base, int field) {
    int len = le16(b, field);
    int rel = le32(b, field + 4);
    // Overflow-safe: a crafted offset near Integer.MAX_VALUE must not wrap past the length check.
    if (len <= 0 || rel < 0 || rel > b.length - base || base + rel > b.length - len) return null;
    return hex(b, base + rel, len);
  }

  /** A security buffer's bytes as text: UTF-16LE (NTLM names are, with the Unicode flag set). */
  private static String bufferText(byte[] b, int base, int field) {
    int len = le16(b, field);
    int rel = le32(b, field + 4);
    if (len <= 0 || rel < 0 || rel > b.length - base || base + rel > b.length - len) return null;
    return new String(b, base + rel, len, StandardCharsets.UTF_16LE);
  }

  private static int le16(byte[] b, int at) {
    if (at + 2 > b.length) return -1;
    return (b[at] & 0xff) | ((b[at + 1] & 0xff) << 8);
  }

  private static int le32(byte[] b, int at) {
    if (at + 4 > b.length) return -1;
    return (b[at] & 0xff) | ((b[at + 1] & 0xff) << 8) | ((b[at + 2] & 0xff) << 16) | ((b[at + 3] & 0xff) << 24);
  }

  private static String hex(byte[] b, int off, int len) {
    StringBuilder sb = new StringBuilder(len * 2);
    for (int k = 0; k < len; k++) sb.append(String.format("%02x", b[off + k]));
    return sb.toString();
  }
}
