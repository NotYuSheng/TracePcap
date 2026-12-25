-- A monitored network's story over a range of its captures (the Monitor Story tab): the same story
-- as Analysis mode's, of how the network changed across the captures from from_snapshot_id to
-- to_snapshot_id (both included). A capture removed later leaves its end of the range NULL, and
-- the page offers a new story.
CREATE TABLE network_stories (
    id                UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    network_id        UUID         NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    from_snapshot_id  UUID         REFERENCES network_snapshots(id) ON DELETE SET NULL,
    to_snapshot_id    UUID         REFERENCES network_snapshots(id) ON DELETE SET NULL,
    -- How many captures the range held when it was written.
    snapshot_count    INTEGER      NOT NULL,
    generated_at      TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    model_used        VARCHAR(100),
    status            VARCHAR(20)  NOT NULL DEFAULT 'COMPLETED',  -- COMPLETED | FAILED
    content           JSONB,
    error_message     TEXT,
    audience          VARCHAR(20),
    focus             VARCHAR(20)
);

CREATE INDEX idx_network_stories_network ON network_stories (network_id, generated_at DESC);
