package com.tracepcap.knowledge.controller;

import com.tracepcap.knowledge.service.TlsHygieneService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/files/{fileId}/tls-findings")
@RequiredArgsConstructor
@Tag(name = "TLS hygiene", description = "A capture's TLS problems by server")
public class TlsFindingsController {

  private final TlsHygieneService tlsHygiene;

  @GetMapping
  @Operation(
      summary = "The capture's TLS problems, by server",
      description = "Expired or not-yet-valid certificates (at the capture's time), a name that doesn't"
          + " match the SNI, self-signed certificates, SSL or TLS before 1.2, weak cipher suites (from"
          + " nDPI), RSA/DSA keys under 2048 bits or EC under 256, and MD5/SHA-1 signatures (#1486). 404 for an unknown capture. No chain is checked"
          + " against a root store: only the leaf certificate is kept.")
  public TlsHygieneService.TlsFindingsResponse list(@PathVariable UUID fileId) {
    return tlsHygiene.forFile(fileId);
  }
}
