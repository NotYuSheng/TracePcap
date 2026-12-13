package com.tracepcap.artifacts.dto;

/** How many of each artifact a capture revealed, for the Artifacts page's section list (#1528). */
public record ArtifactSummary(
    long files, long websites, long dnsNames, long webRequests, long certificates, long userAgents,
    long credentials) {}
