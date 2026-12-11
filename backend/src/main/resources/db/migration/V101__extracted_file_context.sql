-- Where an extracted file came from beyond HTTP (#1483): the SMB share and path, the email's
-- From / To / Subject, the TFTP transfer; and, for an email attachment, the .eml it was in.
ALTER TABLE extracted_files ADD COLUMN source_detail VARCHAR(1000);
ALTER TABLE extracted_files ADD COLUMN parent_id UUID REFERENCES extracted_files(id) ON DELETE SET NULL;
