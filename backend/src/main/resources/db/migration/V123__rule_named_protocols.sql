-- #358: a detection rule can name the protocol of the conversations it matches. The conversation's
-- app_name stays the one field every view, filter, story and Monitor comparison reads; a rule's
-- name replaces it, nDPI's own is kept in ndpi_app_name, and app_named_by says which rule. Rebuilt
-- with custom_signatures whenever rules or matches change, so switching the rule off restores it.
ALTER TABLE detection_rules ADD COLUMN protocol_name VARCHAR(50);
ALTER TABLE conversations
    ADD COLUMN ndpi_app_name VARCHAR(50),
    ADD COLUMN app_named_by  VARCHAR(200);
