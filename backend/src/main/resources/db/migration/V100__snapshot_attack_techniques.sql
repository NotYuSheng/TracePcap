-- The ATT&CK techniques each Monitor snapshot's capture showed (#1482), so a technique new to the
-- network raises a change event without re-investigating every earlier capture.
CREATE TABLE network_snapshot_techniques (
    snapshot_id    UUID         NOT NULL REFERENCES network_snapshots(id) ON DELETE CASCADE,
    technique_id   VARCHAR(12)  NOT NULL,
    tactic_ids     VARCHAR(100) NOT NULL,
    technique_name VARCHAR(255),
    PRIMARY KEY (snapshot_id, technique_id)
);

-- When the snapshot's techniques were recorded; null until then (a snapshot can show none).
ALTER TABLE network_snapshots ADD COLUMN attack_recorded_at TIMESTAMP;
