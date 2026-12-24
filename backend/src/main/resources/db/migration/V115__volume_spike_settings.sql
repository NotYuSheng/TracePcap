-- Volume baselining (#429): a host's traffic this many times its usual is a VOLUME_SPIKE, when it
-- also moved at least this many bytes (so a host going from 2 KB to 20 KB doesn't alert).
ALTER TABLE networks ADD COLUMN volume_spike_ratio DOUBLE PRECISION NOT NULL DEFAULT 5;
ALTER TABLE networks ADD COLUMN volume_spike_min_bytes BIGINT NOT NULL DEFAULT 1048576;
