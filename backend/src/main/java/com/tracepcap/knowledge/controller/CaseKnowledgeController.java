package com.tracepcap.knowledge.controller;

import com.tracepcap.knowledge.dto.AnswerResponse;
import com.tracepcap.knowledge.dto.CaseKnowledgeResponse;
import com.tracepcap.knowledge.dto.InvestigationReportResponse;
import com.tracepcap.knowledge.service.CaptureContextService;
import com.tracepcap.knowledge.service.CaseKnowledgeService;
import com.tracepcap.knowledge.service.CategoryCoverage;
import com.tracepcap.knowledge.service.InvestigationOrchestrator;
import com.tracepcap.knowledge.service.StandardQuestionService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Read surface for the assembled per-file knowledge board (#813). */
@RestController
@RequestMapping("/files")
@RequiredArgsConstructor
@Tag(
    name = "Knowledge",
    description = "The assembled knowledge board for a file — entities, relationships, and findings")
public class CaseKnowledgeController {

  private final CaseKnowledgeService caseKnowledgeService;
  private final StandardQuestionService standardQuestionService;
  private final InvestigationOrchestrator investigationOrchestrator;
  private final CategoryCoverage categoryCoverage;
  private final CaptureContextService captureContext;
  private final com.tracepcap.knowledge.service.HoneypotRoleService honeypotRoles;
  private final com.tracepcap.knowledge.service.AttackFlow attackFlow;

  @GetMapping("/{fileId}/knowledge")
  @Operation(summary = "Assembled knowledge board (entities, relationships, findings) for a file")
  public ResponseEntity<CaseKnowledgeResponse> getKnowledge(@PathVariable UUID fileId) {
    return ResponseEntity.ok(CaseKnowledgeResponse.from(caseKnowledgeService.assemble(fileId)));
  }

  @GetMapping("/{fileId}/answers")
  @Operation(summary = "Deterministic answers to the standard investigation questions for a file")
  public ResponseEntity<List<AnswerResponse>> getAnswers(@PathVariable UUID fileId) {
    return ResponseEntity.ok(
        standardQuestionService.answer(fileId).stream().map(AnswerResponse::from).toList());
  }

  @GetMapping("/{fileId}/investigation")
  @Operation(
      summary = "Autonomous investigation report for a file",
      description =
          "Every standing goal (victim, user, malware, C2) as answered-or-open, with confidence,"
              + " the goals still unknown, and the techniques that contributed (#819). Also every"
              + " investigation category's status on this capture: answered, ruled out, open or"
              + " not observable, with why and the traffic worth a look; where the capture was taken;"
              + " and which hosts read as honeypots.")
  public ResponseEntity<InvestigationReportResponse> getInvestigation(@PathVariable UUID fileId) {
    var report = investigationOrchestrator.investigate(fileId);
    var context = captureContext.forFile(fileId);
    var honeypots = honeypotRoles.forFile(fileId);
    return ResponseEntity.ok(InvestigationReportResponse.from(
        report, categoryCoverage.coverage(fileId, report, context, honeypots), context, honeypots));
  }

  @GetMapping("/{fileId}/attack-flow")
  @Operation(
      summary = "Each host's part in an attack, in time order",
      description =
          "The MITRE ATT&CK tactics each host took part in, earliest first, from the IDS alerts it"
              + " sent or received and the checks that name it (#1478). Each step's tag says where it"
              + " came from: the rule's own metadata, a TracePcap check, or the rule's class."
              + " Busiest hosts first.")
  public ResponseEntity<com.tracepcap.knowledge.dto.AttackFlowResponse> getAttackFlow(
      @PathVariable UUID fileId) {
    var report = investigationOrchestrator.investigate(fileId);
    return ResponseEntity.ok(
        com.tracepcap.knowledge.dto.AttackFlowResponse.from(attackFlow.forFile(fileId, report)));
  }

  @GetMapping("/{fileId}/honeypots/{ip}")
  @Operation(
      summary = "One host's honeypot role",
      description =
          "Whether this host reads as a honeypot, from its banners, certificates and behaviour,"
              + " with analyst evidence and any override. Answers for any host, with no signal"
              + " too, so an analyst can mark one the signatures missed: override or add evidence"
              + " at the adjudication endpoints for the returned question and the host's address.")
  public ResponseEntity<InvestigationReportResponse.HoneypotsResponse> getHoneypotRole(
      @PathVariable UUID fileId, @PathVariable String ip) {
    return ResponseEntity.ok(
        InvestigationReportResponse.HoneypotsResponse.from(honeypotRoles.forHost(fileId, ip)));
  }
}
