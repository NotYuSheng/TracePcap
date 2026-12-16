-- Which scanner setup produced each extracted file's verdict (#1488): a fingerprint of the hash
-- list, the YARA rules and the ClamAV engine/signatures in use. The backfill sweep rescans every
-- stored file whose fingerprint differs from the current one, so turning a scanner on, or updating
-- a list or its rules, reaches files extracted before. Null = never fully scanned (every existing
-- row, and a file a scanner couldn't reach), so those are picked up too.
ALTER TABLE extracted_files ADD COLUMN scanned_with VARCHAR(64);

