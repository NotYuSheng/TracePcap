-- What devices announce they are over mDNS / DNS-SD, SSDP and WS-Discovery (#1458, #343, #1460):
-- one row per host and protocol.
CREATE TABLE host_service_announcements (
    id        BIGSERIAL PRIMARY KEY,
    file_id   UUID          NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    ip        VARCHAR(45)   NOT NULL,
    protocol  VARCHAR(20)   NOT NULL,
    kind      VARCHAR(40),
    model     VARCHAR(120),
    name      VARCHAR(120),
    services  VARCHAR(2000),
    details   JSONB,
    seen      INT           NOT NULL
);
CREATE INDEX idx_host_service_announcements_file_ip ON host_service_announcements (file_id, ip);
