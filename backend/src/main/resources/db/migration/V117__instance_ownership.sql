-- Which backend instance is doing what (#1391), so restart recovery touches only work whose
-- instance is gone, never a live peer's. Each instance heartbeats its row; running work names it.
CREATE TABLE backend_instances (
    id           UUID PRIMARY KEY,
    started_at   TIMESTAMP NOT NULL,
    heartbeat_at TIMESTAMP NOT NULL
);
ALTER TABLE rule_reapply_jobs ADD COLUMN owner_instance UUID;
ALTER TABLE files ADD COLUMN extraction_owner UUID;
