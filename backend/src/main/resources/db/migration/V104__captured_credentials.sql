-- Credentials sent in the clear over the capture (#1528): HTTP Basic, FTP and POP3 USER / PASS,
-- IMAP LOGIN, SMTP AUTH LOGIN / PLAIN. One row per distinct credential (protocol, client, server
-- and port, user, secret), with whether the server accepted it. The secret is read only through
-- the audited reveal; listings mask it.
CREATE TABLE captured_credentials (
    id           BIGSERIAL PRIMARY KEY,
    file_id      UUID          NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    protocol     VARCHAR(10)   NOT NULL,
    mechanism    VARCHAR(20)   NOT NULL,
    client_ip    VARCHAR(45)   NOT NULL,
    client_port  INT           NOT NULL,
    server_ip    VARCHAR(45)   NOT NULL,
    server_port  INT           NOT NULL,
    target       VARCHAR(255),
    username     VARCHAR(255)  NOT NULL,
    secret       TEXT          NOT NULL,
    outcome      VARCHAR(10)   NOT NULL,
    anonymous    BOOLEAN       NOT NULL DEFAULT FALSE,
    first_frame  BIGINT        NOT NULL,
    first_seen   TIMESTAMP,
    seen         INT           NOT NULL
);
CREATE INDEX idx_captured_credentials_file ON captured_credentials (file_id, id);
