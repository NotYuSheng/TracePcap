-- Live state every backend instance can read (#1391): analysis progress, chat turns and AI jobs,
-- which each instance keeps in memory, written through here so a request that reaches another
-- instance still finds them. Short-lived: each value expires, and a sweep removes it.
CREATE TABLE shared_state (
    kind       VARCHAR(32)  NOT NULL,
    key        VARCHAR(128) NOT NULL,
    value      JSONB        NOT NULL,
    expires_at TIMESTAMP    NOT NULL,
    PRIMARY KEY (kind, key)
);
CREATE INDEX idx_shared_state_expires ON shared_state (expires_at);
