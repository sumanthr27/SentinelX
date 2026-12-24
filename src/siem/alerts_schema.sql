CREATE TABLE IF NOT EXISTS alerts (
    alert_id            UUID PRIMARY KEY,
    fingerprint         TEXT UNIQUE NOT NULL,
    rule_name           TEXT NOT NULL,
    severity            TEXT NOT NULL CHECK (severity IN ('Critical', 'High', 'Medium', 'Low')),
    src_ip              TEXT,
    username            TEXT,
    host                TEXT,
    event_count         INTEGER NOT NULL,
    first_seen          TIMESTAMPTZ,
    last_seen           TIMESTAMPTZ,
    description         TEXT NOT NULL,
    evidence_event_ids  JSONB NOT NULL,
    status              TEXT NOT NULL DEFAULT 'Open'
                        CHECK (status IN ('Open', 'Investigating', 'Resolved', 'False Positive')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip   ON alerts (src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_status   ON alerts (status);