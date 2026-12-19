CREATE TABLE IF NOT EXISTS geoip_settings (
    id                     SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled                BOOLEAN NOT NULL DEFAULT TRUE,
    maxmind_license_key    TEXT NOT NULL DEFAULT '',
    license_key_masked     TEXT NOT NULL DEFAULT '',
    datacenter_rigor       DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    datacenter_asns        TEXT NOT NULL DEFAULT '',
    refresh_interval_hours INT NOT NULL DEFAULT 168,
    last_sync_at           TIMESTAMPTZ,
    last_error             TEXT,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
