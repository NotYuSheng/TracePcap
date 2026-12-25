-- #1685: named arrangements of a capture's network map. The capture's map (network_map_edits)
-- stays the working arrangement every reader uses (the page, the draw.io export, the report, the
-- next snapshot's carry-forward); these are saved copies the analyst can apply to it.
CREATE TABLE network_map_arrangements (
    id        UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    file_id   UUID         NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    name      VARCHAR(120) NOT NULL,
    edits     JSONB        NOT NULL,
    saved_at  TIMESTAMP    NOT NULL,
    saved_by  VARCHAR(255),
    CONSTRAINT uq_network_map_arrangement_name UNIQUE (file_id, name)
);
