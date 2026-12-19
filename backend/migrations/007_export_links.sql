CREATE TABLE IF NOT EXISTS export_links (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id          UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    token_hash         TEXT NOT NULL UNIQUE,
    dataset            TEXT NOT NULL,
    query_params       JSONB NOT NULL DEFAULT '{}'::jsonb,
    download_count     INTEGER NOT NULL DEFAULT 0,
    last_downloaded_at TIMESTAMPTZ,
    expires_at         TIMESTAMPTZ NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_export_links_tenant_expires ON export_links(tenant_id, expires_at DESC);
CREATE INDEX IF NOT EXISTS idx_export_links_expires ON export_links(expires_at);
