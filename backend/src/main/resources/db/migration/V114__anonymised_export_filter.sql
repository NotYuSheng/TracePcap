-- An anonymised export of what the conversations page showed (#1485): the filters it was cut to,
-- as that page's query string; NULL for the whole capture.
ALTER TABLE anonymised_exports ADD COLUMN filter_query TEXT;
