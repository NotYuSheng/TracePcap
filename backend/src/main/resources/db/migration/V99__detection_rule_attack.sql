-- A detection rule can say which MITRE ATT&CK tactic, and optionally technique, its matches show
-- (#1481), so analysts' own rules feed the ATT&CK tab like the IDS rules' tags do.
ALTER TABLE detection_rules ADD COLUMN attack_tactic_id VARCHAR(8);
ALTER TABLE detection_rules ADD COLUMN attack_technique_id VARCHAR(12);
