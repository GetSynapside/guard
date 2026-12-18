-- Synapside Guard — P3 Migration (Rule attribution & Analytics performance indexes)

ALTER TABLE traffic_events ADD COLUMN IF NOT EXISTS rule_hint TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_traffic_events_tenant_host_time
    ON traffic_events (tenant_id, host, window_start DESC);

CREATE INDEX IF NOT EXISTS idx_traffic_events_tenant_blocked_time
    ON traffic_events (tenant_id, blocked, window_start DESC);

CREATE INDEX IF NOT EXISTS idx_traffic_events_tenant_status_time
    ON traffic_events (tenant_id, status_code, window_start DESC);

CREATE INDEX IF NOT EXISTS idx_traffic_events_tenant_country_time
    ON traffic_events (tenant_id, country_code, window_start DESC)
    WHERE country_code <> '';

CREATE INDEX IF NOT EXISTS idx_traffic_events_tenant_rule_time
    ON traffic_events (tenant_id, rule_hint, window_start DESC)
    WHERE rule_hint <> '';

CREATE INDEX IF NOT EXISTS idx_decisions_tenant_created
    ON decisions (tenant_id, created_at DESC);
