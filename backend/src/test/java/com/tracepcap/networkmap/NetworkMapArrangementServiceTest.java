package com.tracepcap.networkmap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.tracepcap.config.security.CurrentActor;
import com.tracepcap.file.repository.FileRepository;
import com.tracepcap.governance.AuditLogService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/** Named arrangements of a capture's network map (#1685). */
class NetworkMapArrangementServiceTest {

  private static final UUID FILE = UUID.randomUUID();

  private final NetworkMapArrangementRepository repo = mock(NetworkMapArrangementRepository.class);
  private final FileRepository files = mock(FileRepository.class);
  private final PermissionService permissions = mock(PermissionService.class);
  private final CurrentActor actor = mock(CurrentActor.class);
  private final NetworkMapArrangementService service =
      new NetworkMapArrangementService(repo, files, permissions, mock(AuditLogService.class), actor);

  private static NetworkMapEdits edits() {
    return new NetworkMapEdits(Map.of("10.0.0.5", "user:dmz"),
        List.of(new NetworkMapEdits.UserGroup("user:dmz", "DMZ", "net:office")), Map.of(), Map.of("user:dmz", "the web tier"),
        List.of("10.0.0.5", "10.0.0.6"));
  }

  @Test
  void aNewName_isCreated_withoutTheDeviceList_andANameUsedAgainIsReplaced() {
    when(files.existsById(FILE)).thenReturn(true);
    when(actor.username()).thenReturn("alice");
    when(repo.findByFileIdAndName(FILE, "For the briefing")).thenReturn(Optional.empty());

    var saved = service.save(FILE, new NetworkMapArrangement.SaveRequest("  For the briefing ", edits()));

    verify(permissions).require(PermissionAction.NETWORK_MAP);
    ArgumentCaptor<NetworkMapArrangementEntity> e = ArgumentCaptor.forClass(NetworkMapArrangementEntity.class);
    verify(repo).save(e.capture());
    assertThat(e.getValue().getName()).isEqualTo("For the briefing");
    assertThat(e.getValue().getEdits().known()).as("which devices it knew is the map's, not the arrangement's").isEmpty();
    assertThat(saved.created()).isTrue();
    assertThat(saved.arrangement().groups()).isEqualTo(1);
    assertThat(saved.arrangement().placements()).isEqualTo(1);
    assertThat(saved.arrangement().notes()).isEqualTo(1);
    assertThat(saved.arrangement().edits()).as("the list leaves the edits out").isNull();

    var existing = NetworkMapArrangementEntity.builder().id(UUID.randomUUID()).fileId(FILE).name("For the briefing").build();
    when(repo.findByFileIdAndName(FILE, "For the briefing")).thenReturn(Optional.of(existing));
    assertThat(service.save(FILE, new NetworkMapArrangement.SaveRequest("For the briefing", edits())).created()).isFalse();
  }

  @Test
  void oneArrangement_comesWithItsEdits_andAnotherCapturesIsNotFound() {
    when(files.existsById(FILE)).thenReturn(true);
    UUID id = UUID.randomUUID();
    when(repo.findByIdAndFileId(id, FILE)).thenReturn(Optional.of(
        NetworkMapArrangementEntity.builder().id(id).fileId(FILE).name("x").edits(edits()).build()));
    assertThat(service.get(FILE, id).edits().groups()).hasSize(1);
    when(repo.findByIdAndFileId(any(), any())).thenReturn(Optional.empty());
    assertThatThrownBy(() -> service.get(FILE, UUID.randomUUID())).hasMessageContaining("Arrangement not found");
  }
}
