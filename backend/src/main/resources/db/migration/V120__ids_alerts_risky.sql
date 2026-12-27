-- #452: whether a conversation's stored Suricata alerts include a risk, for the "has risks"
-- filters in SQL. The same rule as IdsAlertLookup.isRisk (Java) and isIdsAlertRisk (TypeScript):
-- an alert of severity 1 or 2 is a risk, as is one whose label carries no severity; severity 3
-- and above (informational, e.g. "ET POLICY curl User-Agent") is not. Labels look like
-- "<signature> (sid:<id> sev:<n>)".
CREATE OR REPLACE FUNCTION ids_alerts_risky(alerts text[]) RETURNS boolean AS $$
    SELECT EXISTS (
        SELECT 1 FROM unnest(alerts) AS a
        WHERE a !~ 'sev:\s*\d' OR a ~ 'sev:\s*[12]\M'
    )
$$ LANGUAGE sql IMMUTABLE PARALLEL SAFE;
