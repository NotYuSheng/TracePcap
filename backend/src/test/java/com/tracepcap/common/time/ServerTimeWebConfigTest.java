package com.tracepcap.common.time;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.TimeZone;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;

/** Stored times leave with the server's offset and arrive with any offset (#1403). */
class ServerTimeWebConfigTest {

  private TimeZone saved;
  private ObjectMapper mapper;

  record Holder(LocalDateTime at) {}

  @BeforeEach
  void setUp() {
    saved = TimeZone.getDefault();
    TimeZone.setDefault(TimeZone.getTimeZone("Asia/Singapore"));
    Jackson2ObjectMapperBuilder builder = new Jackson2ObjectMapperBuilder();
    new ServerTimeWebConfig().serverTimeCustomizer().customize(builder);
    mapper = builder.build();
  }

  @AfterEach
  void restore() {
    TimeZone.setDefault(saved);
  }

  @Test
  void aStoredTimeIsWrittenWithTheServersOffset() throws Exception {
    String json = mapper.writeValueAsString(Map.of("at", LocalDateTime.parse("2020-07-07T17:46:33.959")));
    assertThat(json).isEqualTo("{\"at\":\"2020-07-07T17:46:33.959+08:00\"}");
  }

  @Test
  void aTimeIsReadWithItsOffsetOrInTheServersZone() throws Exception {
    LocalDateTime stored = LocalDateTime.parse("2020-07-07T17:46:33");
    assertThat(mapper.readValue("{\"at\":\"2020-07-07T09:46:33Z\"}", Holder.class).at()).isEqualTo(stored);
    assertThat(mapper.readValue("{\"at\":\"2020-07-07T17:46:33\"}", Holder.class).at()).isEqualTo(stored);
    assertThat(mapper.readValue("{\"at\":null}", Holder.class).at()).isNull();
  }
}
