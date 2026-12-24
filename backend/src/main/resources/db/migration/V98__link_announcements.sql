-- Network devices naming themselves over LLDP and CDP (#1459): a switch, access point or phone's
-- configured name, model and software, the port it announces from, its management address, native
-- VLAN and what it says it is. One row per announcing device and host it was placed on; ip is null
-- when no host in the capture is it (the device sent no IP traffic the capture saw).
CREATE TABLE link_announcements (
    id                    BIGSERIAL PRIMARY KEY,
    file_id               UUID         NOT NULL REFERENCES files (id) ON DELETE CASCADE,
    ip                    VARCHAR(45),
    -- management-address | mac: how the host was found
    matched_by            VARCHAR(20),
    -- LLDP | CDP
    protocol              VARCHAR(8)   NOT NULL,
    mac                   VARCHAR(17)  NOT NULL,
    chassis_id            VARCHAR(64),
    system_name           VARCHAR(255),
    description           TEXT,
    platform              VARCHAR(255),
    software              TEXT,
    port_id               VARCHAR(255),
    port_description      VARCHAR(255),
    -- comma-joined
    management_addresses  TEXT,
    native_vlan           INTEGER,
    -- comma-joined: router, bridge, access-point, phone, repeater, cable-modem, station-only
    capabilities          VARCHAR(255),
    first_seen            TIMESTAMP,
    last_seen             TIMESTAMP,
    seen_count            INTEGER      NOT NULL DEFAULT 1
);
CREATE INDEX idx_link_announcements_file_ip ON link_announcements (file_id, ip);
