package com.tracepcap.conversation.service;

import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.common.time.ServerTime;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * A conversation's traffic over its own time (#430), NetFlow's active timeout without splitting the
 * flow: its packets bucketed by timestamp, bytes each way. "Sent" is what the conversation's source
 * sent, matching the detail's Sent / Received.
 */
@Service
@RequiredArgsConstructor
public class ConversationActivityService {

  /** Buckets asked for are kept to this range: enough to see a shape, few enough to draw. */
  static final int MIN_BUCKETS = 2;
  static final int MAX_BUCKETS = 240;

  private final ConversationLookup conversations;
  private final JdbcTemplate jdbc;

  @Transactional(readOnly = true)
  public ConversationActivityDto activity(UUID conversationId, int buckets) {
    var facts = conversations.conversationFactsById(conversationId)
        .orElseThrow(() -> new ResourceNotFoundException("Conversation not found: " + conversationId));
    var f = facts.flow();
    if (f.startTime() == null || f.endTime() == null) {
      throw new IllegalArgumentException("This conversation has no time span to spread its traffic over");
    }
    int n = Math.max(MIN_BUCKETS, Math.min(MAX_BUCKETS, buckets));
    Instant start = ServerTime.toInstant(f.startTime());
    Instant end = ServerTime.toInstant(f.endTime());
    long spanMs = Math.max(1, end.toEpochMilli() - start.toEpochMilli());
    long bucketMs = Math.max(1, (spanMs + n - 1) / n);
    int count = (int) Math.min(n, (spanMs / bucketMs) + 1);

    long[] sent = new long[count], received = new long[count], packets = new long[count];
    long[] stored = {0};
    String src = f.srcIp();
    Integer srcPort = f.srcPort();
    // file_id first: packets is partitioned by capture, and this keeps the scan to one partition.
    jdbc.query("SELECT timestamp, src_ip, src_port, packet_size FROM packets WHERE file_id = ? AND conversation_id = ?",
        rs -> {
          Timestamp ts = rs.getTimestamp(1);
          if (ts == null) return;
          long at = ServerTime.toInstant(ts.toLocalDateTime()).toEpochMilli() - start.toEpochMilli();
          int i = (int) Math.max(0, Math.min(count - 1, at / bucketMs));
          long size = rs.getLong(4);
          Integer port = (Integer) rs.getObject(3);
          boolean fromSource = Objects.equals(rs.getString(2), src) && (srcPort == null || Objects.equals(port, srcPort));
          if (fromSource) sent[i] += size;
          else received[i] += size;
          packets[i]++;
          stored[0]++;
        }, facts.fileId(), conversationId);

    List<ConversationActivityDto.Bucket> out = new ArrayList<>(count);
    for (int i = 0; i < count; i++) {
      out.add(new ConversationActivityDto.Bucket(start.plusMillis(i * bucketMs), sent[i], received[i], packets[i]));
    }
    return new ConversationActivityDto(start, end, bucketMs, out, stored[0], f.packetCount());
  }
}
