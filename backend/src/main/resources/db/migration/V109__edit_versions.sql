-- An edit counter on each row people edit in Monitor (#444): bumped only by a person's save, not by
-- background work, so a save made from a stale copy is refused (409 STALE_EDIT) instead of silently
-- overwriting someone else's change. Checked and bumped with the row locked.
ALTER TABLE networks ADD COLUMN edit_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE network_snapshots ADD COLUMN edit_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE network_change_events ADD COLUMN edit_version BIGINT NOT NULL DEFAULT 0;
