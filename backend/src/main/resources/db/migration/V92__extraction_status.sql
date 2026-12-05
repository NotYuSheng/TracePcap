-- #1372: file extraction is optional, so it now runs after the analysis commits, in its own
-- transaction: a failure there can no longer roll back the analysis. The capture reads COMPLETED
-- while extraction is still running; this says where it got to. Null when extraction is off.
ALTER TABLE files
    ADD COLUMN extraction_status VARCHAR(20) CHECK (extraction_status IN ('RUNNING', 'DONE', 'FAILED')),
    ADD COLUMN extraction_error  TEXT,
    ADD COLUMN extraction_started_at TIMESTAMP;
