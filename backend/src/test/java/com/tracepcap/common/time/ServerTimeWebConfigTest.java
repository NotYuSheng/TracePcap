package com.tracepcap.common.time;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.LocalDateTime;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;

/** Stored times leave as instants and arrive with any offset, or none for UTC (#1403). */
class ServerTimeWebConfigTest {

  private ObjectMapper mapper;

  record Holder(LocalDateTime at) {}

  @BeforeEach
  void setUp() {
    Jackson2ObjectMapperBuilder builder = new Jackson2ObjectMapperBuilder();
    new ServerTimeWebConfig().serverTimeCustomizer().customize(builder);
    mapper = builder.build();
  }

  @Test
  void aStoredTimeIsWrittenAsAnInstant() throws Exception {
    String json = mapper.writeValueAsString(Map.of("at", LocalDateTime.parse("2020-07-07T09:46:33.959")));
    assertThat(json).isEqualTo("{\"at\":\"2020-07-07T09:46:33.959Z\"}");
  }

  @Test
  void aTimeIsReadWithItsOffsetOrAsUtc() throws Exception {
    LocalDateTime stored = LocalDateTime.parse("2020-07-07T09:46:33");
    assertThat(mapper.readValue("{\"at\":\"2020-07-07T17:46:33+08:00\"}", Holder.class).at()).isEqualTo(stored);
    assertThat(mapper.readValue("{\"at\":\"2020-07-07T09:46:33\"}", Holder.class).at()).isEqualTo(stored);
    assertThat(mapper.readValue("{\"at\":null}", Holder.class).at()).isNull();
  }
}
