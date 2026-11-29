-- #536: the evidence axes (Hardware, Ports / Service, Behaviour) stopped taking overrides when the
-- node details moved every analyst input onto Identity. Host identity still folded old axis
-- overrides into its vote at weight 80; they become what that fold-in made them, host-identity
-- evidence at weight 80, and the axis rows go.
INSERT INTO manual_evidence (question, file_id, entity_key, label, weight, reason, actor, created_at)
SELECT 'host-identity', file_id, entity_key, label, 80,
       'Moved from the '
         || CASE question
              WHEN 'host-hardware' THEN 'Hardware'
              WHEN 'host-service' THEN 'Ports / Service'
              ELSE 'Behaviour'
            END
         || ' correction'
         || COALESCE(': ' || NULLIF(btrim(rationale), ''), ''),
       actor, created_at
FROM human_overrides
WHERE question IN ('host-hardware', 'host-service', 'host-behaviour');

DELETE FROM human_overrides WHERE question IN ('host-hardware', 'host-service', 'host-behaviour');

-- Evidence filed under an axis was never read by anything: it had no effect, and has none to move.
DELETE FROM manual_evidence WHERE question IN ('host-hardware', 'host-service', 'host-behaviour');
