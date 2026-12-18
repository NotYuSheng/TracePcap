package com.tracepcap.report;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import com.tracepcap.common.exception.ForbiddenException;
import com.tracepcap.governance.AuditLogService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Pages and emails in a report are gated and audited like viewing them in the app (#1490). */
class ReportRenderedGateTest {

  private final PermissionService permissions = mock(PermissionService.class);
  private final AuditLogService audit = mock(AuditLogService.class);
  private final ReportController controller = new ReportController(permissions, audit, mock(ReportService.class),
      mock(CompareReportService.class));

  private static ReportRequest asking(ReportRequest.Section... sections) {
    ReportRequest r = new ReportRequest();
    r.setSections(List.of(sections));
    return r;
  }

  @Test
  void withoutThePermissionTheReportIsRefused_andNothingIsAudited() {
    doThrow(new ForbiddenException("no")).when(permissions).require(PermissionAction.VIEW_RENDERED_SESSIONS);
    assertThatThrownBy(() -> controller.downloadReport(UUID.randomUUID(), asking(ReportRequest.Section.RENDERED)))
        .isInstanceOf(ForbiddenException.class);
    verify(audit, never()).recordRequest(any(), any(), any(), any());
  }

  @Test
  void withItTheReportIsAudited() {
    UUID file = UUID.randomUUID();
    controller.downloadReport(file, asking(ReportRequest.Section.HOSTS, ReportRequest.Section.RENDERED));
    verify(audit).recordRequest(eq("file.report.rendered"), eq("file"), eq(file.toString()), any());
  }

  @Test
  void aReportWithoutItNeedsNeitherTheGateNorTheAudit() {
    controller.downloadReport(UUID.randomUUID(), asking(ReportRequest.Section.HOSTS));
    verify(permissions, never()).require(PermissionAction.VIEW_RENDERED_SESSIONS);
    verify(audit, never()).recordRequest(any(), any(), any(), any());
  }
}
