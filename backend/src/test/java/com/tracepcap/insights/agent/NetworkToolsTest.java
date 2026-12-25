package com.tracepcap.insights.agent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.monitor.dto.NetworkSnapshotDto;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.service.NetworkDeviceService;
import com.tracepcap.monitor.service.SnapshotService;
import com.tracepcap.story.chat.ChatTool;
import com.tracepcap.story.chat.ChatToolRegistry;
import com.tracepcap.story.service.LlmToolSpec;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** A monitored network's investigation tools (#626). */
class NetworkToolsTest {

  private static final UUID NET = UUID.randomUUID();
  private static final UUID S1 = UUID.randomUUID(), S2 = UUID.randomUUID();
  private static final UUID F1 = UUID.randomUUID(), F2 = UUID.randomUUID();
  private static final ObjectMapper JSON = new ObjectMapper();
  private static final ChatTool.ChatToolContext CTX = new ChatTool.ChatToolContext(null, NET);

  /** A capture tool that records which capture it was asked about. */
  static class FakeHostTool implements ChatTool {
    final AtomicReference<UUID> fileSeen = new AtomicReference<>();
    final AtomicReference<String> ipSeen = new AtomicReference<>();
    public String name() { return "get_host"; }
    public String label() { return "Host"; }
    public String summary() { return "a host"; }
    public String example() { return ""; }
    public LlmToolSpec spec() { return new LlmToolSpec(name(), "h", LlmToolSpec.schema().build()); }
    public Result run(ChatToolContext ctx, JsonNode args) {
      fileSeen.set(ctx.fileId());
      ipSeen.set(args.path("ip").asText());
      return Result.of("printer, 4 peers", Map.of("peers", 4));
    }
  }

  private static NetworkSnapshotDto snap(UUID id, UUID file, int order) {
    return NetworkSnapshotDto.builder().id(id).networkId(NET).fileId(file).fileName("week" + (order + 1) + ".pcap")
        .snapshotOrder(order).changeCount(order).criticalCount(0).build();
  }

  private static NetworkChangeEventEntity change(NetworkChangeEventEntity.ChangeType type,
      NetworkChangeEventEntity.Severity sev, String key) {
    NetworkSnapshotEntity from = new NetworkSnapshotEntity();
    from.setId(S1);
    NetworkSnapshotEntity to = new NetworkSnapshotEntity();
    to.setId(S2);
    NetworkChangeEventEntity e = new NetworkChangeEventEntity();
    e.setChangeType(type);
    e.setSeverity(sev);
    e.setEntityKey(key);
    e.setFromSnapshot(from);
    e.setToSnapshot(to);
    e.setNewValue(Map.of("mac", "aa:bb"));
    return e;
  }

  private static ChatToolRegistry tools(FakeHostTool host) {
    SnapshotService snaps = mock(SnapshotService.class);
    when(snaps.listSnapshots(NET)).thenReturn(List.of(snap(S2, F2, 1), snap(S1, F1, 0)));
    NetworkChangeEventRepository changes = mock(NetworkChangeEventRepository.class);
    when(changes.findByNetworkIdOrderByDetectedAtDesc(NET)).thenReturn(List.of(
        change(NetworkChangeEventEntity.ChangeType.IP_MAC_DRIFT, NetworkChangeEventEntity.Severity.CRITICAL, "10.0.0.9"),
        change(NetworkChangeEventEntity.ChangeType.MAC_ADDED, NetworkChangeEventEntity.Severity.INFO, "aa:bb:cc:dd:ee:ff")));
    return new NetworkTools(changes, snaps, mock(NetworkDeviceService.class))
        .registry(new ChatToolRegistry(List.of(host)));
  }

  @Test
  void changesAreNumberedBySnapshot_andFilterable() throws Exception {
    var reg = tools(new FakeHostTool());
    var all = reg.find("change_events").orElseThrow().run(CTX, JSON.readTree("{}"));
    assertThat(all.summary()).startsWith("2 changes");
    assertThat(JSON.writeValueAsString(all.data())).contains("\"from\":1").contains("\"to\":2");
    var critical = reg.find("change_events").orElseThrow().run(CTX, JSON.readTree("{\"severity\":\"critical\"}"));
    assertThat(critical.summary()).startsWith("1 change");
    var none = reg.find("change_events").orElseThrow().run(CTX, JSON.readTree("{\"snapshot\":1}"));
    assertThat(none.summary()).startsWith("0 changes");
  }

  @Test
  void snapshotsComeInOrderFromOne() throws Exception {
    var r = tools(new FakeHostTool()).find("snapshots").orElseThrow().run(CTX, JSON.readTree("{}"));
    assertThat(JSON.writeValueAsString(r.data())).containsSubsequence("\"snapshot\":1", "week1.pcap", "\"snapshot\":2", "week2.pcap");
  }

  @Test
  void aDrillDownRunsTheCaptureToolOnThatSnapshotsCapture() throws Exception {
    FakeHostTool host = new FakeHostTool();
    var r = tools(host).find("in_snapshot").orElseThrow()
        .run(CTX, JSON.readTree("{\"snapshot\":2,\"tool\":\"get_host\",\"arguments\":{\"ip\":\"10.0.0.9\"}}"));
    assertThat(host.fileSeen.get()).isEqualTo(F2);
    assertThat(host.ipSeen.get()).isEqualTo("10.0.0.9");
    assertThat(r.summary()).isEqualTo("snapshot 2: printer, 4 peers");
  }

  @Test
  void aDrillDownRefusesToolsAndSnapshotsItCantUse() throws Exception {
    var reg = tools(new FakeHostTool());
    ChatTool in = reg.find("in_snapshot").orElseThrow();
    assertThatThrownBy(() -> in.run(CTX, JSON.readTree("{\"snapshot\":3,\"tool\":\"get_host\"}")))
        .hasMessageContaining("snapshots 1 to 2");
    assertThatThrownBy(() -> in.run(CTX, JSON.readTree("{\"snapshot\":1,\"tool\":\"check_filter\"}")))
        .hasMessageContaining("Not a tool for one snapshot");
  }

  @Test
  void aScopedRegistry_readsOnlyItsRangesSnapshotsAndChanges() throws Exception {
    // A story over snapshot 1 alone: snapshot 2 and the change into it are out of reach.
    SnapshotService snaps = mock(SnapshotService.class);
    when(snaps.listSnapshots(NET)).thenReturn(List.of(snap(S2, F2, 1), snap(S1, F1, 0)));
    NetworkChangeEventRepository changes = mock(NetworkChangeEventRepository.class);
    when(changes.findByNetworkIdOrderByDetectedAtDesc(NET)).thenReturn(List.of(
        change(NetworkChangeEventEntity.ChangeType.IP_MAC_DRIFT, NetworkChangeEventEntity.Severity.CRITICAL, "10.0.0.9")));
    var reg = new NetworkTools(changes, snaps, mock(NetworkDeviceService.class))
        .registry(new ChatToolRegistry(List.of(new FakeHostTool())), new NetworkTools.Scope(1, 1));

    assertThat(reg.find("change_events").orElseThrow().run(CTX, JSON.readTree("{}")).summary()).startsWith("0 changes");
    assertThat(JSON.writeValueAsString(reg.find("snapshots").orElseThrow().run(CTX, JSON.readTree("{}")).data()))
        .contains("week1.pcap").doesNotContain("week2.pcap");
    assertThatThrownBy(() -> reg.find("in_snapshot").orElseThrow()
        .run(CTX, JSON.readTree("{\"snapshot\":2,\"tool\":\"get_host\"}")))
        .hasMessageContaining("covers snapshots 1 to 1");
  }

  @Test
  void aStepReadsBackFromStoredJsonWithAPlainMapper() throws Exception {
    // Insights store their steps in their JSON and read them back with their own mapper.
    var step = com.tracepcap.story.chat.dto.ChatTurnDto.ChatStepDto.builder()
        .tool("change_events").label("Changes").arguments("{}").status("DONE").summary("2 changes").ms(5L).build();
    String json = JSON.writeValueAsString(List.of(step));
    var back = JSON.readValue(json, new com.fasterxml.jackson.core.type.TypeReference<
        List<com.tracepcap.story.chat.dto.ChatTurnDto.ChatStepDto>>() {});
    assertThat(back).containsExactly(step);
  }

  @Test
  void deviceSnapshotsUseTheSameNumbersAsTheOtherTools() throws Exception {
    NetworkDeviceService devices = mock(NetworkDeviceService.class);
    var d = com.tracepcap.monitor.dto.NetworkDeviceDto.builder().mac("aa:bb:cc:dd:ee:ff")
        .addresses(List.of(com.tracepcap.monitor.dto.NetworkDeviceDto.Address.builder()
            .ip("10.0.0.9").firstSnapshot(1).lastSnapshot(2).build()))
        .build();
    when(devices.list(any(), any(), any(), org.mockito.ArgumentMatchers.anyInt(), org.mockito.ArgumentMatchers.anyInt()))
        .thenReturn(com.tracepcap.common.dto.PagedResponse.of(List.of(d), 1, 1, 20));
    var reg = new NetworkTools(mock(NetworkChangeEventRepository.class), mock(SnapshotService.class), devices)
        .registry(new ChatToolRegistry(List.of()));
    var r = reg.find("devices").orElseThrow().run(CTX, JSON.readTree("{}"));
    assertThat(JSON.writeValueAsString(r.data())).contains("10.0.0.9 (snapshots 1–2)");
  }
}
