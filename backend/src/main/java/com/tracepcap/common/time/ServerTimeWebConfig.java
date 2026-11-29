package com.tracepcap.common.time;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.JsonSerializer;
import com.fasterxml.jackson.databind.SerializerProvider;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeParseException;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.format.FormatterRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * How a stored time crosses the API (#1403). It goes out as a UTC instant ({@code
 * 2020-07-07T09:46:33.959Z}). It comes in, as JSON or as a query parameter, with any offset, or
 * with none for UTC. Before this, it went out as a zone-less array on the server's clock, and the
 * browser read that on its own clock. Each person now picks the clock they read times on (#1413).
 */
@Configuration
public class ServerTimeWebConfig implements WebMvcConfigurer {

  @Bean
  public Jackson2ObjectMapperBuilderCustomizer serverTimeCustomizer() {
    return builder -> builder.serializerByType(LocalDateTime.class, new Writer()).deserializerByType(LocalDateTime.class, new Reader());
  }

  @Override
  public void addFormatters(FormatterRegistry registry) {
    registry.addConverter(
        String.class, LocalDateTime.class, text -> text == null || text.isBlank() ? null : ServerTime.parse(text));
  }

  static final class Writer extends JsonSerializer<LocalDateTime> {
    @Override
    public void serialize(LocalDateTime value, JsonGenerator gen, SerializerProvider provider) throws IOException {
      gen.writeString(ServerTime.iso(value));
    }
  }

  static final class Reader extends JsonDeserializer<LocalDateTime> {
    @Override
    public LocalDateTime deserialize(JsonParser p, DeserializationContext ctxt) throws IOException {
      String text = p.getValueAsString();
      if (text == null || text.isBlank()) return null;
      try {
        return ServerTime.parse(text);
      } catch (DateTimeParseException e) {
        return (LocalDateTime) ctxt.handleWeirdStringValue(LocalDateTime.class, text, "not an ISO-8601 date-time");
      }
    }
  }
}
