package com.tracepcap.common.time;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.env.ConfigurableEnvironment;

/**
 * Pins the JVM to UTC before any bean exists, whatever starts Spring Boot: {@code main}, a {@code
 * @SpringBootTest} run from an IDE, or anything else. {@code LocalDateTime.now()} and the database
 * session then agree with {@link ServerTime} (#1403). Registered in {@code META-INF/spring.factories}.
 */
public class UtcEnvironmentPostProcessor implements EnvironmentPostProcessor {

  @Override
  public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
    ServerTime.pinToUtc();
  }
}
