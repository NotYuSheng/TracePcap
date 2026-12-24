package com.tracepcap.monitor.dto;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * A network made from a bundle (#482): its id and name (with "(imported)" when the name was taken),
 * how many rows of each kind came in, and anything left out, with why.
 */
public record NetworkBundleImportDto(UUID networkId, String name, Map<String, Integer> imported, List<String> skipped) {}
