package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.service.HostnameResolverService.Claim;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** LLMNR, certificate and SNI names (#511). */
class HostnameGapSourcesTest {

  private final HostnameResolverService resolver = new HostnameResolverService();

  /** A row in FIELDS order: protocol, ip.src, ..., dns.resp.name(4), dns.a(5), dns.aaaa(6), ptr(7), qry(8). */
  private static String[] row(String proto, String src, String respName, String a, String ptr, String qry) {
    return new String[] {proto, src, "", "", respName, a, "", ptr, qry, "", "", ""};
  }

  private Map<Claim, Boolean> parse(String[] row) {
    Map<Claim, Boolean> out = new LinkedHashMap<>();
    resolver.parseRow(row, out);
    return out;
  }

  @Test
  void anLlmnrAnswerNamesTheHostItsAddressIs() {
    assertThat(parse(row("LLMNR", "10.0.0.7", "DESKTOP-ABC", "10.0.0.7", "", "DESKTOP-ABC")).keySet())
        .containsExactly(new Claim("10.0.0.7", "DESKTOP-ABC", HostnameResolverService.SOURCE_LLMNR));
  }

  @Test
  void anLlmnrReverseAnswerUsesThePtrNotTheArpaName() {
    assertThat(parse(row("LLMNR", "172.16.66.36", "36.66.16.172.in-addr.arpa", "", "DC01.corp.local",
            "36.66.16.172.in-addr.arpa")).keySet())
        .containsExactly(new Claim("172.16.66.36", "DC01.corp.local", HostnameResolverService.SOURCE_LLMNR));
    // No PTR in the answer: nothing, never the .arpa name itself (as in PCAP-ATTACK's WMI capture).
    assertThat(parse(row("LLMNR", "172.16.66.36", "36.66.16.172.in-addr.arpa", "", "",
            "36.66.16.172.in-addr.arpa"))).isEmpty();
  }

  private static PcapParserService.ConversationInfo conv(String src, String dst, String initiator,
      String subject, String sni) {
    return conv(src, dst, initiator, subject, sni, "TLS");
  }

  private static PcapParserService.ConversationInfo conv(String src, String dst, String initiator,
      String subject, String sni, String app) {
    PcapParserService.ConversationInfo c = new PcapParserService.ConversationInfo();
    c.setSrcIp(src);
    c.setDstIp(dst);
    c.setInitiatorIp(initiator);
    c.setTlsSubject(subject);
    c.setHostname(sni);
    c.setAppName(app);
    return c;
  }

  @Test
  void certificateAndSniNamesLandOnTheServerSide() {
    List<Claim> claims = HostnameResolverService.fromConversations(List.of(
        conv("10.0.0.5", "93.184.216.34", "10.0.0.5", "CN=www.example.com, O=Example", "example.com"),
        // Stored the other way round, but the client opened it: still the server's name.
        conv("151.101.1.69", "10.0.0.5", "10.0.0.5", null, "cdn.example.net")));
    assertThat(claims).containsExactly(
        new Claim("93.184.216.34", "www.example.com", HostnameResolverService.SOURCE_TLS_CERT),
        new Claim("93.184.216.34", "example.com", HostnameResolverService.SOURCE_SNI),
        new Claim("151.101.1.69", "cdn.example.net", HostnameResolverService.SOURCE_SNI));
  }

  @Test
  void wildcardsAndAddressesNameNoOneHost() {
    assertThat(HostnameResolverService.fromConversations(List.of(
        conv("10.0.0.5", "93.184.216.34", "10.0.0.5", "CN=*.example.com", "93.184.216.34")))).isEmpty();
    assertThat(HostnameResolverService.commonName("O=Example/CN=api.example.com")).isEqualTo("api.example.com");
    assertThat(HostnameResolverService.commonName("O=Example")).isNull();
  }

  @Test
  void aDnsQueryNameNamesNotTheResolver() {
    // nDPI puts a DNS query's name in the same field as SNI: the resolver must not be named by it.
    assertThat(HostnameResolverService.fromConversations(List.of(
        conv("10.0.0.5", "10.0.0.1", "10.0.0.5", null, "www.google.com", "DNS")))).isEmpty();
  }

  @Test
  void groupAddressesAreNeverNamed() {
    assertThat(HostnameResolverService.fromConversations(List.of(
        conv("0.0.0.0", "255.255.255.255", null, null, "android-abc", "TLS"),
        conv("10.0.0.5", "224.0.0.251", null, null, "printer.local", "TLS")))).isEmpty();
  }

  @Test
  void aServerAskedForSeveralNamesIsNamedByNone() {
    // A proxy or CDN answers to many names: naming it after the first would mislabel it.
    assertThat(HostnameResolverService.fromConversations(List.of(
        conv("10.0.0.5", "10.0.0.3", "10.0.0.5", null, "ads.example.net"),
        conv("10.0.0.6", "10.0.0.3", "10.0.0.6", null, "news.example.org")))).isEmpty();
  }

  @Test
  void localhostIsNoServersName() {
    assertThat(HostnameResolverService.fromConversations(List.of(
        conv("10.0.0.5", "192.168.1.1", "10.0.0.5", "CN=localhost", "localhost")))).isEmpty();
  }

  @Test
  void anLlmnrAnswerForAnotherAddressIsNotTaken() {
    assertThat(parse(row("LLMNR", "10.0.0.66", "FILESRV", "10.0.0.20", "", "FILESRV"))).isEmpty();
  }

  @Test
  void anAddressAnsweringForManyNamesIsAPoisonerAndNamedByNone() {
    var claims = List.of(
        new Claim("10.0.0.66", "WPAD", HostnameResolverService.SOURCE_LLMNR),
        new Claim("10.0.0.66", "FILESRV", HostnameResolverService.SOURCE_LLMNR),
        new Claim("10.0.0.66", "PRINTSRV", HostnameResolverService.SOURCE_LLMNR),
        new Claim("10.0.0.66", "attacker-box", HostnameResolverService.SOURCE_DHCP),
        new Claim("10.0.0.7", "DESKTOP-ABC", HostnameResolverService.SOURCE_LLMNR));
    assertThat(HostnameResolverService.poisonersRemoved(claims)).containsExactly(
        new Claim("10.0.0.66", "attacker-box", HostnameResolverService.SOURCE_DHCP),
        new Claim("10.0.0.7", "DESKTOP-ABC", HostnameResolverService.SOURCE_LLMNR));
  }

  @Test
  void aSelfNamedHostOutranksItsCertificateWhichOutranksSni() {
    var adjudicator = new HostnameAdjudicator();
    var won = adjudicator.adjudicate(List.of(
        new Claim("10.0.0.9", "asked-for.example", HostnameResolverService.SOURCE_SNI),
        new Claim("10.0.0.9", "cert-name.example", HostnameResolverService.SOURCE_TLS_CERT),
        new Claim("10.0.0.8", "asked-for-only.example", HostnameResolverService.SOURCE_SNI),
        new Claim("10.0.0.8", "nas01", HostnameResolverService.SOURCE_LLMNR)));
    assertThat(won.get("10.0.0.9").hostname()).isEqualTo("cert-name.example");
    assertThat(won.get("10.0.0.8").hostname()).isEqualTo("nas01");
  }
}
