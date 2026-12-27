package com.tracepcap.insights.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.insights.dto.NetworkStoryRequest;
import com.tracepcap.insights.entity.NetworkStoryEntity;
import com.tracepcap.insights.repository.NetworkAnnotationRepository;
import com.tracepcap.insights.repository.NetworkExternalEventRepository;
import com.tracepcap.insights.repository.NetworkStoryRepository;
import com.tracepcap.insights.repository.NodeRoleRepository;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkEntity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.repository.NetworkRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import com.tracepcap.notes.repository.EntityNoteRepository;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/** The Monitor Story over a range of captures. */
class NetworkStoryServiceTest {

  private static final UUID NET = UUID.randomUUID();

  private final NetworkStoryRepository stories = mock(NetworkStoryRepository.class);
  private final NetworkRepository networks = mock(NetworkRepository.class);
  private final NetworkSnapshotRepository snapshots = mock(NetworkSnapshotRepository.class);
  private final NetworkChangeEventRepository changes = mock(NetworkChangeEventRepository.class);
  private final NetworkExternalEventRepository external = mock(NetworkExternalEventRepository.class);
  private final NetworkAnnotationRepository annotations = mock(NetworkAnnotationRepository.class);
  private final NodeRoleRepository roles = mock(NodeRoleRepository.class);
  private final EntityNoteRepository notes = mock(EntityNoteRepository.class);
  private final com.tracepcap.story.service.LlmClient llm = mock(com.tracepcap.story.service.LlmClient.class);
  private final com.tracepcap.common.settings.LlmSettings settings = mock(com.tracepcap.common.settings.LlmSettings.class);
  private final NetworkInsightService insights = new NetworkInsightService(
      null, networks, null, null, null, null, null, null, null, null, null, null, null);
  private final NetworkStoryService service = new NetworkStoryService(stories, networks, snapshots, changes, external,
      annotations, roles, notes, insights, llm, settings, new ObjectMapper(), null, null);

  private final NetworkEntity network = new NetworkEntity();
  private final List<NetworkSnapshotEntity> caps = List.of(cap(0), cap(1), cap(2));

  private static NetworkSnapshotEntity cap(int order) {
    NetworkSnapshotEntity s = new NetworkSnapshotEntity();
    s.setId(UUID.randomUUID());
    s.setSnapshotOrder(order);
    FileEntity f = new FileEntity();
    f.setId(UUID.randomUUID());
    f.setFileName("week" + (order + 1) + ".pcap");
    s.setFile(f);
    return s;
  }

  private NetworkChangeEventEntity changeInto(NetworkSnapshotEntity to, String key) {
    NetworkChangeEventEntity e = new NetworkChangeEventEntity();
    e.setChangeType(NetworkChangeEventEntity.ChangeType.MAC_ADDED);
    e.setSeverity(NetworkChangeEventEntity.Severity.INFO);
    e.setEntityKey(key);
    e.setToSnapshot(to);
    return e;
  }

  private void given() {
    network.setId(NET);
    network.setName("Office");
    when(networks.findById(NET)).thenReturn(Optional.of(network));
    when(snapshots.findByNetworkIdWithFileOrderBySnapshotOrderAsc(NET)).thenReturn(caps);
    when(changes.findByNetworkIdOrderByDetectedAtDesc(NET)).thenReturn(List.of(
        changeInto(caps.get(0), "10.0.0.1"), changeInto(caps.get(1), "10.0.0.2"), changeInto(caps.get(2), "10.0.0.3")));
    when(settings.model()).thenReturn("test-model");
  }

  @Test
  void aRange_isGivenOnlyItsCapturesChanges_andIsStoredWithTheStory() throws Exception {
    given();
    when(llm.generateCompletion(anyString(), anyString())).thenReturn("{\"headline\":\"h\",\"narrative\":[]}");

    var dto = service.generate(NET, new NetworkStoryRequest(caps.get(1).getId(), caps.get(2).getId(), null, null));

    ArgumentCaptor<String> system = ArgumentCaptor.forClass(String.class);
    ArgumentCaptor<String> user = ArgumentCaptor.forClass(String.class);
    verify(llm).generateCompletion(system.capture(), user.capture());
    assertThat(system.getValue()).contains("across snapshots 2 to 3").contains("\"headline\"");
    assertThat(user.getValue()).contains("10.0.0.2").contains("10.0.0.3").doesNotContain("10.0.0.1")
        .contains("week2.pcap").doesNotContain("week1.pcap");
    ArgumentCaptor<NetworkStoryEntity> saved = ArgumentCaptor.forClass(NetworkStoryEntity.class);
    verify(stories).save(saved.capture());
    assertThat(saved.getValue().getFromSnapshotId()).isEqualTo(caps.get(1).getId());
    assertThat(saved.getValue().getToSnapshotId()).isEqualTo(caps.get(2).getId());
    assertThat(saved.getValue().getSnapshotCount()).isEqualTo(2);
    assertThat(dto.getStatus()).isEqualTo("COMPLETED");
    assertThat(dto.getFromNumber()).isEqualTo(2);
    assertThat(dto.getStory()).containsEntry("headline", "h");
  }

  @Test
  void noRange_isTheWholeTimeline_andOneCaptureIsSaidSo() throws Exception {
    given();
    when(llm.generateCompletion(anyString(), anyString())).thenReturn("{\"headline\":\"h\"}");
    service.generate(NET, null);
    ArgumentCaptor<NetworkStoryEntity> saved = ArgumentCaptor.forClass(NetworkStoryEntity.class);
    verify(stories).save(saved.capture());
    assertThat(saved.getValue().getSnapshotCount()).isEqualTo(3);
    assertThat(NetworkStoryService.systemPrompt("TECHNICAL", "SECURITY", "snapshot 2")).contains("across snapshot 2,");
  }

  @Test
  void aFailedWrite_isStoredAsFailed_withItsRange() throws Exception {
    given();
    when(llm.generateCompletion(anyString(), anyString())).thenThrow(new RuntimeException("model down"));
    var dto = service.generate(NET, null);
    assertThat(dto.getStatus()).isEqualTo("FAILED");
    assertThat(dto.getErrorMessage()).contains("model down");
    verify(stories).save(any());
  }

  @Test
  void aBadRange_failsBeforeAnythingIsQueued() {
    given();
    assertThatThrownBy(() -> service.checkRange(NET, new NetworkStoryRequest(caps.get(2).getId(), caps.get(0).getId(), null, null)))
        .hasMessageContaining("comes after");
    assertThatThrownBy(() -> service.checkRange(NET, new NetworkStoryRequest(UUID.randomUUID(), null, null, null)))
        .hasMessageContaining("isn't one of this network's");
  }

  @Test
  @SuppressWarnings("unchecked")
  void aNearlyRightReply_isNormalised_andOneThatIsntAStoryFails() throws Exception {
    ObjectMapper m = new ObjectMapper();
    String out = NetworkStoryService.normalise("""
        {"headline": "h",
         "narrative": [{"content": "no title", "type": "weird"}, "not an object"],
         "timeline": [{"timestamp": "2024-02-19T09:00:00", "title": "memo"}],
         "highlights": "not a list",
         "correlations": [{"externalEvent": "memo", "networkChange": "gw", "explanation": "x", "extra": 1}],
         "suggestedQuestions": ["q1", 2]}
        """, m);
    var story = m.readValue(out, java.util.Map.class);
    var narrative = (java.util.List<java.util.Map<String, Object>>) story.get("narrative");
    assertThat(narrative).singleElement().satisfies(n -> {
      assertThat(n).containsEntry("title", "").containsEntry("type", "detail");
    });
    var timeline = (java.util.List<java.util.Map<String, Object>>) story.get("timeline");
    assertThat(timeline.get(0).get("timestamp")).isInstanceOf(Number.class);
    assertThat((java.util.List<?>) story.get("highlights")).isEmpty();
    assertThat((java.util.List<Object>) story.get("suggestedQuestions")).containsExactly("q1");
    assertThat(((java.util.List<java.util.Map<String, Object>>) story.get("correlations")).get(0)).doesNotContainKey("extra");

    assertThatThrownBy(() -> NetworkStoryService.normalise("[1, 2]", m)).hasMessageContaining("wasn't a story");
    assertThatThrownBy(() -> NetworkStoryService.normalise("{\"narrative\": []}", m)).hasMessageContaining("no story in it");
  }

  @Test
  void eachRange_isItsOwnJob() {
    given();
    assertThat(service.checkRange(NET, new NetworkStoryRequest(caps.get(1).getId(), null, null, null)))
        .isEqualTo(caps.get(1).getId() + ":" + caps.get(2).getId());
    assertThat(service.checkRange(NET, null)).isEqualTo(caps.get(0).getId() + ":" + caps.get(2).getId());
  }
}
