-- #536: the evidence axes (Hardware, Ports / Service, Behaviour) stopped taking overrides when the
-- node details moved every analyst input onto Identity. Host identity still folded old axis
-- overrides into its vote at weight 80; an analyst's own one becomes what that fold-in made it,
-- host-identity evidence at weight 80, dated when it was last changed. A stale one says so in its
-- reason, as the drift warning it carried no longer has anywhere to show.
INSERT INTO manual_evidence (question, file_id, entity_key, label, weight, reason, actor, created_at)
SELECT 'host-identity', file_id, entity_key, label, 80,
       'Moved from the '
         || CASE question
              WHEN 'host-hardware' THEN 'Hardware'
              WHEN 'host-service' THEN 'Ports / Service'
              ELSE 'Behaviour'
            END
         || ' correction'
         || COALESCE(': ' || NULLIF(btrim(rationale), ''), '')
         || CASE WHEN stale_since IS NOT NULL
              THEN ' (it was flagged stale: '
                   || COALESCE(NULLIF((SELECT string_agg(f, '; ') FROM jsonb_array_elements_text(
                        CASE WHEN jsonb_typeof(stale_fields) = 'array' THEN stale_fields ELSE '[]'::jsonb END) f), ''),
                        'the host changed')
                   || ')'
              ELSE '' END,
       actor, COALESCE(updated_at, created_at)
FROM human_overrides
WHERE question IN ('host-hardware', 'host-service', 'host-behaviour')
  AND origin = 'MANUAL';

-- Copies carried forward to later monitor snapshots were derived from those, and evidence doesn't
-- carry forward: they go with the rest of the axis rows rather than becoming permanent evidence.
DELETE FROM human_overrides WHERE question IN ('host-hardware', 'host-service', 'host-behaviour');

-- Evidence filed under an axis was never read by anything: it had no effect, and has none to move.
DELETE FROM manual_evidence WHERE question IN ('host-hardware', 'host-service', 'host-behaviour');
