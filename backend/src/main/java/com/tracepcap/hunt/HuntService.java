package com.tracepcap.hunt;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.common.exception.ForbiddenException;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.common.time.ServerTime;
import com.tracepcap.config.security.CurrentActor;
import java.sql.ResultSet;
import java.sql.SQLException;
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

/** Runs hunts over a capture's facts, and keeps saved ones (#1491). */
@Service
@RequiredArgsConstructor
public class HuntService {

  /** A hunt answers while someone waits: past this, Postgres stops it. */
  static final int TIMEOUT_MS = 10_000;

  private final JdbcTemplate jdbc;
  private final ObjectMapper json;
  private final CurrentActor actor;

  public List<HuntSourceDto> sources() {
    return HuntCatalog.sources().stream().map(s -> new HuntSourceDto(s.key(), s.label(), s.description(),
        s.fields().values().stream().map(f -> new HuntSourceDto.FieldDto(f.key(), f.label(), f.kind().name())).toList(),
        s.measures().values().stream().map(m -> new HuntSourceDto.MeasureDto(m.key(), m.label())).toList())).toList();
  }

  @Transactional(readOnly = true)
  public HuntResultDto run(UUID fileId, HuntDefinition hunt) {
    if (!Boolean.TRUE.equals(jdbc.queryForObject("SELECT EXISTS (SELECT 1 FROM files WHERE id = ?)", Boolean.class,
        fileId))) {
      throw new ResourceNotFoundException("File not found: " + fileId);
    }
    HuntCompiler.Compiled q = HuntCompiler.compile(fileId, hunt);
    jdbc.execute("SET LOCAL statement_timeout = " + TIMEOUT_MS);
    int width = q.columns().size();
    List<List<Object>> rows = jdbc.query(q.sql(), (rs, n) -> row(rs, width), q.params().toArray());
    boolean truncated = rows.size() > q.limit();
    return new HuntResultDto(q.columns(), truncated ? rows.subList(0, q.limit()) : rows, truncated);
  }

  private static List<Object> row(ResultSet rs, int width) throws SQLException {
    List<Object> row = new ArrayList<>(width);
    for (int i = 1; i <= width; i++) {
      Object v = rs.getObject(i);
      // Numbers as numbers, the rest as text: a sum is a BigDecimal, a count a Long.
      row.add(v == null || v instanceof Number || v instanceof Boolean ? v : v.toString());
    }
    return row;
  }

  // ---- saved hunts

  public List<SavedHuntDto> list() {
    return jdbc.query("SELECT * FROM saved_hunts ORDER BY lower(name)", (rs, n) -> map(rs));
  }

  public SavedHuntDto create(SavedHuntDto.Request request) {
    HuntCompiler.compile(UUID.randomUUID(), request.definition()); // refuses a hunt that couldn't run
    UUID id = UUID.randomUUID();
    Timestamp now = Timestamp.valueOf(ServerTime.of(Instant.now()));
    jdbc.update("INSERT INTO saved_hunts (id, name, definition, created_by, created_at, updated_at)"
        + " VALUES (?, ?, CAST(? AS jsonb), ?, ?, ?)", id, request.name().trim(), write(request.definition()),
        actor.username(), now, now);
    return get(id);
  }

  public SavedHuntDto update(UUID id, SavedHuntDto.Request request) {
    mayChange(get(id));
    HuntCompiler.compile(UUID.randomUUID(), request.definition());
    jdbc.update("UPDATE saved_hunts SET name = ?, definition = CAST(? AS jsonb), updated_at = ? WHERE id = ?",
        request.name().trim(), write(request.definition()), Timestamp.valueOf(ServerTime.of(Instant.now())), id);
    return get(id);
  }

  public void delete(UUID id) {
    mayChange(get(id));
    jdbc.update("DELETE FROM saved_hunts WHERE id = ?", id);
  }

  public SavedHuntDto get(UUID id) {
    return jdbc.query("SELECT * FROM saved_hunts WHERE id = ?", (rs, n) -> map(rs), id).stream().findFirst()
        .orElseThrow(() -> new ResourceNotFoundException("Saved hunt not found: " + id));
  }

  /** Anyone may save a hunt; only who saved it, or an admin, may change or delete it. */
  private void mayChange(SavedHuntDto hunt) {
    if (actor.isAdmin() || Objects.equals(hunt.createdBy(), actor.username())) return;
    throw new ForbiddenException("Only whoever saved this hunt, or an admin, can change it");
  }

  private SavedHuntDto map(ResultSet rs) throws SQLException {
    HuntDefinition definition;
    try {
      definition = json.readValue(rs.getString("definition"), HuntDefinition.class);
    } catch (JsonProcessingException e) {
      definition = null;
    }
    return new SavedHuntDto((UUID) rs.getObject("id"), rs.getString("name"), definition, rs.getString("created_by"),
        ServerTime.toInstant(rs.getTimestamp("created_at").toLocalDateTime()),
        ServerTime.toInstant(rs.getTimestamp("updated_at").toLocalDateTime()));
  }

  private String write(HuntDefinition d) {
    try {
      return json.writeValueAsString(d);
    } catch (JsonProcessingException e) {
      throw new IllegalArgumentException("The hunt couldn't be saved");
    }
  }
}
