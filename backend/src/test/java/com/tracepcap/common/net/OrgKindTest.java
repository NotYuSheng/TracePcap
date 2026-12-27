package com.tracepcap.common.net;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class OrgKindTest {

  @Test
  void vpnProviders_beforeTheHostTheyRentFrom() {
    assertThat(OrgKind.classify("Mullvad VPN AB")).isEqualTo(OrgKind.VPN);
    assertThat(OrgKind.classify("Nord Security / NordVPN")).isEqualTo(OrgKind.VPN);
    assertThat(OrgKind.classify("Private Internet Access")).isEqualTo(OrgKind.VPN);
    assertThat(OrgKind.classify("Proton AG")).isEqualTo(OrgKind.VPN);
  }

  @Test
  void bigCloudAndCdnBrands_areCdn() {
    assertThat(OrgKind.classify("Amazon.com, Inc.")).isEqualTo(OrgKind.CDN);
    assertThat(OrgKind.classify("Fastly, Inc.")).isEqualTo(OrgKind.CDN);
    assertThat(OrgKind.classify("Level 3 Communications")).isEqualTo(OrgKind.CDN);
    assertThat(OrgKind.classify("Microsoft Corporation")).isEqualTo(OrgKind.CDN);
    assertThat(OrgKind.isCdn("Cloudflare, Inc.")).isTrue();
  }

  @Test
  void rentableServers_areHosting_notCdn() {
    // Anyone can rent one, so they front C2 and exfil: kept apart from the CDN brands.
    assertThat(OrgKind.classify("DigitalOcean, LLC")).isEqualTo(OrgKind.HOSTING);
    assertThat(OrgKind.classify("Hetzner Online GmbH")).isEqualTo(OrgKind.HOSTING);
    assertThat(OrgKind.classify("OVH SAS")).isEqualTo(OrgKind.HOSTING);
    assertThat(OrgKind.classify("UAB Host Baltic")).isEqualTo(OrgKind.HOSTING);
    assertThat(OrgKind.classify("RouterHosting LLC")).isEqualTo(OrgKind.HOSTING);
    assertThat(OrgKind.classify("Ace Data Centers, Inc.")).isEqualTo(OrgKind.HOSTING);
    assertThat(OrgKind.isCdn("DigitalOcean, LLC")).isFalse();
  }

  @Test
  void telcos_areIsp() {
    assertThat(OrgKind.classify("Singapore Telecommunications Ltd")).isEqualTo(OrgKind.ISP);
    assertThat(OrgKind.classify("Comcast Cable Communications, LLC")).isEqualTo(OrgKind.ISP);
    assertThat(OrgKind.classify("Verizon Business")).isEqualTo(OrgKind.ISP);
    assertThat(OrgKind.classify("NTT Communications Corporation")).isEqualTo(OrgKind.ISP);
    assertThat(OrgKind.classify("Limited liability company Kursktelecom")).isEqualTo(OrgKind.ISP);
    assertThat(OrgKind.classify("1&1 Versatel GmbH")).isEqualTo(OrgKind.ISP);
  }

  @Test
  void universitiesAndGovernment() {
    assertThat(OrgKind.classify("National University of Singapore")).isEqualTo(OrgKind.EDUCATION);
    assertThat(OrgKind.classify("Massachusetts Institute of Technology"))
        .isEqualTo(OrgKind.EDUCATION);
    assertThat(OrgKind.classify("DoD Network Information Center")).isEqualTo(OrgKind.GOVERNMENT);
  }

  @Test
  void shortNamesMatchWholeWordsOnly() {
    // "aws" inside "Kaws", "meta" inside "Metatel", "ntt" inside "Pinttech": not matches.
    assertThat(OrgKind.classify("Kaws Networks")).isEqualTo(OrgKind.UNKNOWN);
    assertThat(OrgKind.classify("Metatel Ltd")).isEqualTo(OrgKind.UNKNOWN);
    assertThat(OrgKind.classify("Pinttech Ltd")).isEqualTo(OrgKind.UNKNOWN);
  }

  @Test
  void lookalikesFromRealGeoIpNames_areNotMisread() {
    // Names from the DB-IP ASN database that an earlier list got wrong.
    assertThat(OrgKind.classify("AZURE TECHNOLOGY CO., LIMITED")).isNotEqualTo(OrgKind.CDN);
    assertThat(OrgKind.classify("Internet Systems Consortium, Inc.")).isEqualTo(OrgKind.UNKNOWN);
    assertThat(OrgKind.classify("London Internet Exchange Ltd.")).isEqualTo(OrgKind.UNKNOWN);
  }

  @Test
  void unknownOrMissing_isUnknown_andLabelsNull() {
    assertThat(OrgKind.classify(null)).isEqualTo(OrgKind.UNKNOWN);
    assertThat(OrgKind.classify("  ")).isEqualTo(OrgKind.UNKNOWN);
    assertThat(OrgKind.classify("Acme Widgets Pte Ltd")).isEqualTo(OrgKind.UNKNOWN);
    assertThat(OrgKind.label("Acme Widgets Pte Ltd")).isNull();
    assertThat(OrgKind.label("Hetzner Online GmbH")).isEqualTo("HOSTING");
    // Unattributed is not "a CDN": a transfer to an address nobody owns up to stays visible.
    assertThat(OrgKind.isCdn(null)).isFalse();
  }
}
