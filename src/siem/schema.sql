CREATE TABLE IF NOT EXISTS security_events (
    event_id       UUID PRIMARY KEY,
    timestamp      TIMESTAMPTZ NOT NULL,
    collected_at   TIMESTAMPTZ NOT NULL,
    source_type    TEXT NOT NULL,
    host           TEXT,
    username       TEXT,
    src_ip         TEXT,
    dst_ip         TEXT,
    dst_port       INTEGER,
    event_type     TEXT NOT NULL,
    event_id_code  INTEGER,
    action         TEXT,
    status         TEXT NOT NULL,
    bytes_sent     BIGINT,
    bytes_received BIGINT,
    message        TEXT,
    raw_message    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp  ON security_events (timestamp);
CREATE INDEX IF NOT EXISTS idx_events_src_ip     ON security_events (src_ip);
CREATE INDEX IF NOT EXISTS idx_events_username   ON security_events (username);
CREATE INDEX IF NOT EXISTS idx_events_type_stat  ON security_events (event_type, status);