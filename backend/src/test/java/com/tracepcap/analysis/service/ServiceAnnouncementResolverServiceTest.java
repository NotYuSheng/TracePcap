package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.tracepcap.analysis.service.ServiceAnnouncementResolverService.Announcement;
import java.io.File;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What devices announce over mDNS, SSDP and WS-Discovery (#1458, #343, #1460). */
class ServiceAnnouncementResolverServiceTest {

  private static boolean tshark() {
    try {
      return new ProcessBuilder("tshark", "--version").start().waitFor() == 0;
    } catch (Exception e) {
      return false;
    }
  }

  private static Announcement of(List<Announcement> all, String ip) {
    return all.stream().filter(a -> a.ip().equals(ip)).findFirst().orElse(null);
  }

  /** service-announcements.pcap (see its .gen.py): four devices announce, a laptop only asks. */
  @Test
  void eachDeviceSaysWhatItIs_andAClientsQueryIsNotAnAnnouncement() {
    assumeTrue(tshark(), "tshark not installed");
    var all = new ServiceAnnouncementResolverService().resolve(new File("src/test/resources/fixtures/service-announcements.pcap"));
    assertThat(all).extracting(Announcement::ip).containsExactlyInAnyOrder("10.0.0.40", "10.0.0.50", "10.0.0.60", "10.0.0.70");

    var cast = of(all, "10.0.0.40");
    assertThat(cast.protocol()).isEqualTo("mDNS");
    assertThat(cast.kind()).isEqualTo("Media device");
    assertThat(cast.model()).isEqualTo("Chromecast Ultra");
    assertThat(cast.name()).isEqualTo("Living Room TV");
    assertThat(cast.services()).contains("_googlecast._tcp");

    var printer = of(all, "10.0.0.50");
    assertThat(printer.kind()).isEqualTo("Printer");
    assertThat(printer.model()).isEqualTo("HP LaserJet 400 M401dne");
    assertThat(printer.name()).isEqualTo("Office Printer");

    var tv = of(all, "10.0.0.60");
    assertThat(tv.protocol()).isEqualTo("SSDP");
    assertThat(tv.kind()).isEqualTo("Media device");
    assertThat(tv.details()).containsEntry("server", "Linux/4.9 UPnP/1.0 Samsung-TV/1.0")
        .containsEntry("location", "http://10.0.0.60:49152/description.xml");

    var camera = of(all, "10.0.0.70");
    assertThat(camera.protocol()).isEqualTo("WS-Discovery");
    assertThat(camera.kind()).isEqualTo("Camera");
    assertThat(camera.model()).isEqualTo("DS-2CD2042WD");
    assertThat(camera.name()).isEqualTo("HIKVISION");
  }

  @Test
  void anMSearchAndAProbeAreNotAnnouncements() {
    assertThat(ServiceAnnouncementResolverService.ssdpHeaders("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n")).isNull();
    assertThat(ServiceAnnouncementResolverService.wsDiscovery(
        "<s:Envelope><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action></s:Header></s:Envelope>"))
        .isNull();
  }

  @Test
  void votes_aPrinterIot_aComputerLower_andFileSharingNone() {
    var votes = ServiceAnnouncementResolverService.deviceVotes(List.of(
        new Announcement("10.0.0.50", "mDNS", "Printer", "HP LaserJet", null, List.of("_ipp._tcp"), Map.of(), 2),
        new Announcement("10.0.0.80", "WS-Discovery", "Computer", null, null, List.of("pub:Computer"), Map.of(), 1),
        new Announcement("10.0.0.90", "mDNS", "File sharing", null, null, List.of("_smb._tcp"), Map.of(), 1)));
    assertThat(votes).containsOnlyKeys("10.0.0.50", "10.0.0.80");
    assertThat(votes.get("10.0.0.50").get(0).deviceType()).isEqualTo("IOT");
    assertThat(votes.get("10.0.0.80").get(0).weight()).isEqualTo(20);
  }
}
