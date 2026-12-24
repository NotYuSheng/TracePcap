-- #648: a MAC hand-over an analyst linked as one device isn't a device arriving and another
-- leaving. Its MAC_ADDED / MAC_REMOVED events are reviewed by that decision; undoing it reopens them.
ALTER TABLE network_change_events
    ADD COLUMN resolved_by_link BIGINT REFERENCES device_links (id) ON DELETE SET NULL;
CREATE INDEX idx_change_events_resolved_by_link ON network_change_events (resolved_by_link)
    WHERE resolved_by_link IS NOT NULL;
