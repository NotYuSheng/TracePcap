-- Anonymised exports of a capture (#1485): the rewritten pcap is in storage; the key and what each
-- address, MAC and name became stay here, so what a recipient refers to can be traced back.
CREATE TABLE anonymised_exports (
    id                 UUID PRIMARY KEY,
    file_id            UUID NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    created_by         VARCHAR(255),
    created_at         TIMESTAMP NOT NULL,
    finished_at        TIMESTAMP,
    status             VARCHAR(16) NOT NULL,
    keep_vendor_prefix BOOLEAN NOT NULL,
    keep_payload       VARCHAR(64) NOT NULL DEFAULT '',
    key_hex            VARCHAR(64) NOT NULL,
    object_path        VARCHAR(512),
    packet_count       BIGINT,
    address_count      INT,
    mac_count          INT,
    name_count         INT,
    error              VARCHAR(500)
);
CREATE INDEX idx_anonymised_exports_file ON anonymised_exports (file_id, created_at DESC);

CREATE TABLE anonymised_export_mappings (
    export_id   UUID NOT NULL REFERENCES anonymised_exports(id) ON DELETE CASCADE,
    kind        VARCHAR(8) NOT NULL,
    original    VARCHAR(255) NOT NULL,
    replacement VARCHAR(255) NOT NULL,
    PRIMARY KEY (export_id, kind, original)
);
