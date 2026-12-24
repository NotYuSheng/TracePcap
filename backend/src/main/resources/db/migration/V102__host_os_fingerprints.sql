-- A passive OS guess per host from its TCP SYNs and SYN-ACKs (#1487), matched against bundled
-- p0f-format signatures. One row per host and side (a client's SYN, a server's SYN-ACK).
CREATE TABLE host_os_fingerprints (
    id           BIGSERIAL PRIMARY KEY,
    file_id      UUID         NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    ip           VARCHAR(45)  NOT NULL,
    side         VARCHAR(10)  NOT NULL,
    os_name      VARCHAR(100) NOT NULL,
    os_flavor    VARCHAR(100),
    os_class     VARCHAR(10),
    generic      BOOLEAN      NOT NULL DEFAULT FALSE,
    source       VARCHAR(20)  NOT NULL,
    confidence   INT          NOT NULL,
    fuzzy        BOOLEAN      NOT NULL DEFAULT FALSE,
    signature    VARCHAR(255),
    matched      VARCHAR(255),
    packets      INT          NOT NULL
);
CREATE INDEX idx_host_os_fingerprints_file_ip ON host_os_fingerprints (file_id, ip);
