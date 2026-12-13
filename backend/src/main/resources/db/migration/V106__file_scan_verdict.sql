-- A scan verdict on each extracted file (#1488): the result of checking it against a malware hash
-- list (and, later, ClamAV / YARA). A null verdict means not checked (no list loaded, or no match
-- yet). The detail holds the malware family when known.
ALTER TABLE extracted_files
    ADD COLUMN scan_verdict VARCHAR(16),
    ADD COLUMN scan_detail  VARCHAR(255);
