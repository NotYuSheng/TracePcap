-- Password hashes seen on the wire, beside the cleartext credentials (#1528): NetNTLMv1 / v2 from
-- NTLM authentication (SMB, HTTP, LDAP, RPC, mail). Each row of captured_credentials is now either
-- a cleartext password or a hash; a hash carries its type, its hashcat mode, and whether it's
-- salted. The hashcat string lives in `secret`, read only through the audited reveal.
ALTER TABLE captured_credentials
    ADD COLUMN secret_kind  VARCHAR(10) NOT NULL DEFAULT 'password',
    ADD COLUMN hash_type    VARCHAR(40),
    ADD COLUMN hashcat_mode INT,
    ADD COLUMN salted       BOOLEAN     NOT NULL DEFAULT FALSE;
