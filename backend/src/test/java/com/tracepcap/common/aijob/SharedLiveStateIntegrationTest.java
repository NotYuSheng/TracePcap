package com.tracepcap.common.aijob;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.dto.AnalysisProgressResponse;
import com.tracepcap.analysis.service.AnalysisProgressService;
import com.tracepcap.common.db.ClusterLock;
import com.tracepcap.common.db.SharedState;
import com.tracepcap.config.security.CurrentActor;
import java.time.Clock;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

/** Two instances (#1391): AI jobs and progress one writes, the other sees; the model runs one job at a time. */
@SpringBootTest
@Testcontainers
class SharedLiveStateIntegrationTest {

  @Container
  static final PostgreSQLContainer<?> POSTGRES =
      new PostgreSQLContainer<>(DockerImageName.parse("postgres:15-alpine"));

  // Chainguard MinIO: see HoneypotLookupIntegrationTest for why not Docker Hub or quay.io.
  @Container
  static final GenericContainer<?> MINIO =
      new GenericContainer<>(DockerImageName.parse("cgr.dev/chainguard/minio:latest"))
          .withEnv("MINIO_ROOT_USER", "minioadmin")
          .withEnv("MINIO_ROOT_PASSWORD", "minioadmin")
          .withCommand("server", "/data")
          .withExposedPorts(9000)
          .waitingFor(Wait.forHttp("/minio/health/ready").forPort(9000));

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry) {
    registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
    registry.add("spring.datasource.username", POSTGRES::getUsername);
    registry.add("spring.datasource.password", POSTGRES::getPassword);
    registry.add(
        "minio.endpoint", () -> "http://" + MINIO.getHost() + ":" + MINIO.getMappedPort(9000));
    registry.add("minio.access-key", () -> "minioadmin");
    registry.add("minio.secret-key", () -> "minioadmin");
  }

  @Autowired private SharedState shared;
  @Autowired private ClusterLock lock;

  private AiJobService instance() {
    CurrentActor actor = mock(CurrentActor.class);
    when(actor.username()).thenReturn("ana");
    when(actor.isAdmin()).thenReturn(true);
    AiJobService s = new AiJobService(actor, Clock.systemUTC(), Executors.newSingleThreadExecutor());
    s.setShared(shared);
    s.setModelLock(lock);
    return s;
  }

  @Test
  void aJobOnOneInstanceIsSeenAndCancellableFromTheOther_andTheModelRunsOneAtATime() throws Exception {
    AiJobService a = instance(), b = instance();
    AtomicInteger running = new AtomicInteger(), most = new AtomicInteger();
    CountDownLatch release = new CountDownLatch(1);
    java.util.concurrent.Callable<String> slow = () -> {
      most.accumulateAndGet(running.incrementAndGet(), Math::max);
      release.await(10, TimeUnit.SECONDS);
      Thread.sleep(200);
      running.decrementAndGet();
      return "ok";
    };
    UUID subjectA = UUID.randomUUID(), subjectB = UUID.randomUUID(), subjectC = UUID.randomUUID();
    AiJobDto onA = a.submit("story", subjectA, "A", slow);
    // A's job holds the model; B's waits for it, across instances.
    Thread.sleep(500);
    AiJobDto onB = b.submit("story", subjectB, "B", slow);
    AiJobDto toCancel = b.submit("story", subjectC, "C", slow);

    assertThat(b.get(onA.getId()).getStatus()).as("B sees A's job").isEqualTo("RUNNING");
    assertThat(a.list(null, null)).extracting(AiJobDto::getId).contains(onA.getId(), onB.getId());
    assertThat(b.submit("story", subjectA, "A again", slow).getId()).as("no second job for the same subject")
        .isEqualTo(onA.getId());
    assertThat(a.cancel(toCancel.getId()).getStatus()).as("A cancels B's waiting job").isEqualTo("CANCELLED");

    release.countDown();
    for (int i = 0; i < 100 && !("DONE".equals(a.get(onB.getId()).getStatus())); i++) Thread.sleep(100);
    assertThat(b.get(onB.getId()).getStatus()).isEqualTo("DONE");
    assertThat(a.get(onA.getId()).getStatus()).isEqualTo("DONE");
    for (int i = 0; i < 50 && !"CANCELLED".equals(b.get(toCancel.getId()).getStatus()); i++) Thread.sleep(100);
    assertThat(b.get(toCancel.getId()).getStatus()).isEqualTo("CANCELLED");
    assertThat(most.get()).as("never two model jobs at once").isEqualTo(1);
  }

  @Test
  void progressOneInstancePublishesTheOtherReads() throws Exception {
    AnalysisProgressService a = new AnalysisProgressService(), b = new AnalysisProgressService();
    var setter = AnalysisProgressService.class.getDeclaredMethod("setShared", SharedState.class);
    setter.setAccessible(true);
    setter.invoke(a, shared);
    setter.invoke(b, shared);
    UUID file = UUID.randomUUID();
    assertThat(b.get(file)).isEmpty();
    AnalysisProgressResponse p = new AnalysisProgressResponse(2, 6, "parse", 40);
    a.update(file, p);
    assertThat(b.get(file)).contains(p);
    a.clear(file);
    assertThat(b.get(file)).isEmpty();
  }
}
