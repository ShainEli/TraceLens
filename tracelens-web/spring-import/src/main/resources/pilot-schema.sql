CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'responder',
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS audit_log (
    id BIGSERIAL PRIMARY KEY,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    detail JSONB NOT NULL DEFAULT '{}',
    ip TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log (created_at DESC);
CREATE TABLE IF NOT EXISTS user_customers (
    username TEXT NOT NULL,
    customer_id BIGINT NOT NULL,
    PRIMARY KEY (username, customer_id)
);
CREATE INDEX IF NOT EXISTS idx_uc_customer ON user_customers (customer_id);
CREATE TABLE IF NOT EXISTS batches (
    id UUID PRIMARY KEY,
    module TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    hostname TEXT,
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    uploaded_by TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ready',
    meta JSONB NOT NULL DEFAULT '{}',
    object_key TEXT,
    last_accessed TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_batches_module_time ON batches (module, uploaded_at DESC);
CREATE TABLE IF NOT EXISTS batch_events (
    batch_id UUID PRIMARY KEY,
    module TEXT NOT NULL,
    rows BIGINT NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ready',
    error TEXT NOT NULL DEFAULT '',
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ev_windows (
    batch_id UUID NOT NULL, id BIGINT NOT NULL, source_file TEXT NOT NULL,
    record_id BIGINT, time BIGINT NOT NULL DEFAULT 0, event_id BIGINT,
    provider TEXT, channel TEXT, level BIGINT, login_type BIGINT, username TEXT, ip TEXT,
    summary TEXT, data_json JSONB,
    search_text TEXT GENERATED ALWAYS AS (
        COALESCE(summary,'') || ' ' || COALESCE(ip,'') || ' ' || COALESCE(username,'')
        || ' ' || COALESCE(provider,'') || ' ' || COALESCE(event_id::text,'') || ' ' || COALESCE(data_json::text,'')
    ) STORED,
    PRIMARY KEY (batch_id, id)
) PARTITION BY LIST (batch_id);
ALTER TABLE ev_windows ADD COLUMN IF NOT EXISTS source_path TEXT;
ALTER TABLE ev_windows ADD COLUMN IF NOT EXISTS computer TEXT;
CREATE INDEX IF NOT EXISTS idx_evw_time ON ev_windows (batch_id, time DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_evw_event ON ev_windows (batch_id, event_id);
CREATE INDEX IF NOT EXISTS idx_evw_ip ON ev_windows (batch_id, ip);
CREATE TABLE IF NOT EXISTS ev_linux (
    batch_id UUID NOT NULL,
    id BIGINT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT,
    time BIGINT NOT NULL DEFAULT 0,
    hostname TEXT,
    username TEXT,
    ip TEXT,
    path TEXT,
    content TEXT,
    summary TEXT,
    search_text TEXT GENERATED ALWAYS AS (
        COALESCE(summary,'') || ' ' || COALESCE(content,'') || ' ' || COALESCE(path,'')
        || ' ' || COALESCE(ip,'') || ' ' || COALESCE(username,'') || ' ' || COALESCE(source,'')
    ) STORED,
    PRIMARY KEY (batch_id, id)
) PARTITION BY LIST (batch_id);
ALTER TABLE ev_linux ADD COLUMN IF NOT EXISTS source_path TEXT;
CREATE INDEX IF NOT EXISTS idx_evl_time ON ev_linux (batch_id, time DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_evl_source ON ev_linux (batch_id, source);
CREATE INDEX IF NOT EXISTS idx_evl_kind ON ev_linux (batch_id, kind);
CREATE INDEX IF NOT EXISTS idx_evl_ip ON ev_linux (batch_id, ip);
CREATE TABLE IF NOT EXISTS ev_middleware (
    batch_id UUID NOT NULL,
    id BIGINT NOT NULL,
    time BIGINT NOT NULL DEFAULT 0,
    source_ip TEXT,
    source_port BIGINT,
    method TEXT,
    uri TEXT,
    status BIGINT,
    request_size BIGINT,
    response_size BIGINT,
    response_time BIGINT,
    referer TEXT,
    user_agent TEXT,
    middleware_type TEXT,
    xff TEXT,
    search_text TEXT GENERATED ALWAYS AS (
        COALESCE(uri,'') || ' ' || COALESCE(source_ip,'') || ' ' || COALESCE(method,'')
        || ' ' || COALESCE(user_agent,'') || ' ' || COALESCE(referer,'')
    ) STORED,
    PRIMARY KEY (batch_id, id)
) PARTITION BY LIST (batch_id);
ALTER TABLE ev_middleware ADD COLUMN IF NOT EXISTS source_path TEXT;
CREATE INDEX IF NOT EXISTS idx_evm_time ON ev_middleware (batch_id, time DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_evm_ip ON ev_middleware (batch_id, source_ip);
CREATE TABLE IF NOT EXISTS ev_middleware_errors (
    batch_id UUID NOT NULL,
    id BIGINT NOT NULL,
    file TEXT NOT NULL,
    line_no BIGINT,
    kind TEXT,
    ip TEXT,
    content TEXT,
    PRIMARY KEY (batch_id, id)
) PARTITION BY LIST (batch_id);
ALTER TABLE ev_middleware_errors ADD COLUMN IF NOT EXISTS source_path TEXT;
CREATE INDEX IF NOT EXISTS idx_evme_kind ON ev_middleware_errors (batch_id, kind);
CREATE TABLE IF NOT EXISTS ev_database (
    batch_id UUID NOT NULL,
    id BIGINT NOT NULL,
    source TEXT NOT NULL,
    kind TEXT,
    time BIGINT NOT NULL DEFAULT 0,
    ip TEXT,
    hostname TEXT,
    username TEXT,
    program TEXT,
    service TEXT,
    content TEXT,
    summary TEXT,
    search_text TEXT GENERATED ALWAYS AS (
        COALESCE(content,'') || ' ' || COALESCE(summary,'') || ' ' || COALESCE(program,'') || ' ' || COALESCE(ip,'')
    ) STORED,
    PRIMARY KEY (batch_id, id)
) PARTITION BY LIST (batch_id);
ALTER TABLE ev_database ADD COLUMN IF NOT EXISTS source_path TEXT;
CREATE INDEX IF NOT EXISTS idx_evd_time ON ev_database (batch_id, time ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_evd_source ON ev_database (batch_id, source);
CREATE INDEX IF NOT EXISTS idx_evd_kind ON ev_database (batch_id, kind);
CREATE INDEX IF NOT EXISTS idx_evd_ip ON ev_database (batch_id, ip);
CREATE TABLE IF NOT EXISTS ev_edr_rows (
    batch_id UUID NOT NULL,
    table_name TEXT NOT NULL,
    id BIGINT NOT NULL,
    row JSONB NOT NULL,
    vals_text TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (batch_id, table_name, id)
) PARTITION BY LIST (batch_id);
ALTER TABLE ev_edr_rows ADD COLUMN IF NOT EXISTS source_path TEXT;
CREATE INDEX IF NOT EXISTS idx_eve_table ON ev_edr_rows (batch_id, table_name, id DESC);
CREATE TABLE IF NOT EXISTS ev_edr_tables (
    batch_id UUID NOT NULL,
    table_name TEXT NOT NULL,
    columns JSONB NOT NULL,
    rows BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (batch_id, table_name)
);
ALTER TABLE ev_edr_tables ADD COLUMN IF NOT EXISTS column_defs JSONB;
