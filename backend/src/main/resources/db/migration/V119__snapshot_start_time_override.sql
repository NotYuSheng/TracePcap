-- A capture's start time set by hand (#359): a capture recorded on a wrong clock, or one that
-- should sit elsewhere in the network's order. NULL = the capture's own first packet time.
-- UTC, like every stored time (ServerTime).
ALTER TABLE network_snapshots ADD COLUMN start_time_override TIMESTAMP NULL;
