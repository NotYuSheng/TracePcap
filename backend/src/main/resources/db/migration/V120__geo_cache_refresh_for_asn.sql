-- #295: offline lookups now read DB-IP ASN Lite too, so they give an address's ASN and org.
-- Rows the offline DB cached without them are marked stale, so the next analysis that sees
-- the address looks it up again; nothing else reads looked_up_at.
UPDATE ip_geo_cache SET looked_up_at = TIMESTAMP '2000-01-01 00:00:00'
WHERE geo_source = 'mmdb' AND asn IS NULL AND country_code IS NOT NULL;
