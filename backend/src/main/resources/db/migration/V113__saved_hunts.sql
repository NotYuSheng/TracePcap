-- Saved hunts (#1491): a hunt built once, run against any capture. The definition names catalogue
-- entries only (source, fields, measures) and the values to filter on; it is never SQL.
CREATE TABLE saved_hunts (
    id          UUID PRIMARY KEY,
    name        VARCHAR(200) NOT NULL,
    definition  JSONB NOT NULL,
    created_by  VARCHAR(255),
    created_at  TIMESTAMP NOT NULL,
    updated_at  TIMESTAMP NOT NULL
);
CREATE INDEX idx_saved_hunts_name ON saved_hunts (lower(name));
