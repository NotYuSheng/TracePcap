package com.tracepcap.artifacts.dto;

/** A captured password, revealed (#1528). The reveal is in the audit log. */
public record RevealedSecret(String secret) {}
