-- Synapside Guard — PostgreSQL 18 Initial Schema

CREATE SEQUENCE IF NOT EXISTS decision_rev_seq START 1;

CREATE TABLE IF NOT EXISTS tenants (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                TEXT NOT NULL UNIQUE,
    plan                TEXT NOT NULL DEFAULT 'selfhosted',
    use_global_feed     BOOLEAN NOT NULL DEFAULT TRUE,
    max_events_per_min  INTEGER NOT NULL DEFAULT 60000,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agents (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    agent_type      TEXT NOT NULL DEFAULT 'traefik',
    api_key_hash    TEXT NOT NULL UNIQUE,
    api_key_prefix  TEXT NOT NULL,
    last_seen_at    TIMESTAMPTZ,
    last_cursor     BIGINT NOT NULL DEFAULT 0,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_agents_tenant ON agents(tenant_id);

CREATE TABLE IF NOT EXISTS decisions (
    id              BIGSERIAL PRIMARY KEY,
    revision_id     BIGINT NOT NULL DEFAULT nextval('decision_rev_seq'),
    scope           TEXT NOT NULL CHECK (scope IN ('global', 'tenant')),
    tenant_id       UUID REFERENCES tenants(id) ON DELETE CASCADE,
    target_type     TEXT NOT NULL CHECK (target_type IN ('ip', 'cidr', 'domain')),
    target_value    TEXT NOT NULL,
    target_cidr     CIDR,
    action          TEXT NOT NULL CHECK (action IN ('ban', 'unban')),
    status_code     SMALLINT NOT NULL DEFAULT 403,
    reason          TEXT NOT NULL,
    dry_run         BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (scope = 'global' AND tenant_id IS NULL) OR
        (scope = 'tenant' AND tenant_id IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_decisions_global
    ON decisions (target_type, target_value)
    WHERE scope = 'global';

CREATE UNIQUE INDEX IF NOT EXISTS uq_decisions_tenant
    ON decisions (tenant_id, target_type, target_value)
    WHERE scope = 'tenant';

CREATE INDEX IF NOT EXISTS idx_decisions_sync_tenant
    ON decisions (tenant_id, revision_id)
    WHERE scope = 'tenant' AND dry_run = FALSE;

CREATE INDEX IF NOT EXISTS idx_decisions_sync_global
    ON decisions (revision_id)
    WHERE scope = 'global' AND dry_run = FALSE;

CREATE INDEX IF NOT EXISTS idx_decisions_expires
    ON decisions (expires_at)
    WHERE action = 'ban' AND expires_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS allowlist (
    id              BIGSERIAL PRIMARY KEY,
    scope           TEXT NOT NULL CHECK (scope IN ('system', 'tenant')),
    tenant_id       UUID REFERENCES tenants(id) ON DELETE CASCADE,
    target_type     TEXT NOT NULL CHECK (target_type IN ('ip', 'cidr', 'domain')),
    target_value    TEXT NOT NULL,
    target_cidr     CIDR,
    note            TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (scope = 'system' AND tenant_id IS NULL) OR
        (scope = 'tenant' AND tenant_id IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_allowlist_system
    ON allowlist (target_type, target_value)
    WHERE scope = 'system';

CREATE UNIQUE INDEX IF NOT EXISTS uq_allowlist_tenant
    ON allowlist (tenant_id, target_type, target_value)
    WHERE scope = 'tenant';

CREATE INDEX IF NOT EXISTS idx_allowlist_cidr ON allowlist USING GIST (target_cidr inet_ops);
CREATE INDEX IF NOT EXISTS idx_allowlist_tenant ON allowlist (tenant_id, target_type);

CREATE TABLE IF NOT EXISTS rules (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    rule_key         TEXT NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    dry_run          BOOLEAN NOT NULL DEFAULT FALSE,
    threshold        INTEGER NOT NULL,
    window_sec       INTEGER NOT NULL,
    ban_duration_sec INTEGER NOT NULL DEFAULT 3600,
    status_code      SMALLINT NOT NULL DEFAULT 403,
    config_json      JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, rule_key)
);

CREATE TABLE IF NOT EXISTS traffic_events (
    window_start    TIMESTAMPTZ NOT NULL,
    tenant_id       UUID NOT NULL,
    agent_id        UUID NOT NULL,
    client_ip       INET NOT NULL,
    host            TEXT NOT NULL,
    method          TEXT NOT NULL,
    path            TEXT NOT NULL,
    user_agent      TEXT NOT NULL DEFAULT '',
    status_code     SMALLINT NOT NULL,
    req_count       INTEGER NOT NULL DEFAULT 1,
    avg_dur_ms      INTEGER NOT NULL DEFAULT 0,
    blocked         BOOLEAN NOT NULL DEFAULT FALSE
) PARTITION BY RANGE (window_start);

CREATE INDEX IF NOT EXISTS idx_traffic_events_tenant_time
    ON traffic_events (tenant_id, window_start DESC);

CREATE INDEX IF NOT EXISTS idx_traffic_events_ip_time
    ON traffic_events (tenant_id, client_ip, window_start DESC);

-- System allowlist seed (anti self-lockout: loopback & RFC1918 private networks)
INSERT INTO allowlist (scope, tenant_id, target_type, target_value, target_cidr, note)
VALUES
    ('system', NULL, 'cidr', '127.0.0.0/8',    '127.0.0.0/8'::cidr,    'IPv4 Loopback'),
    ('system', NULL, 'cidr', '::1/128',        '::1/128'::cidr,        'IPv6 Loopback'),
    ('system', NULL, 'cidr', '10.0.0.0/8',     '10.0.0.0/8'::cidr,     'RFC1918 Private'),
    ('system', NULL, 'cidr', '172.16.0.0/12',  '172.16.0.0/12'::cidr,  'RFC1918 / Docker Private'),
    ('system', NULL, 'cidr', '192.168.0.0/16', '192.168.0.0/16'::cidr, 'RFC1918 Private')
ON CONFLICT DO NOTHING;
