-- Synapside Guard — P1 Migration (Scoped Rules & Real-Time Alert Channels)

ALTER TABLE rules ADD COLUMN IF NOT EXISTS is_custom BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE rules ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS alert_channels (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    channel_type    TEXT NOT NULL CHECK (channel_type IN ('discord', 'telegram', 'slack', 'webhook')),
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    cooldown_sec    INTEGER NOT NULL DEFAULT 300 CHECK (cooldown_sec >= 0 AND cooldown_sec <= 86400),
    notify_dry_run  BOOLEAN NOT NULL DEFAULT FALSE,
    config_secret   TEXT NOT NULL,
    target_masked   TEXT NOT NULL,
    last_sent_at    TIMESTAMPTZ,
    last_error      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_channels_tenant ON alert_channels(tenant_id, enabled);
