-- Customer multi-host session pilot: cross-module, customer-scoped fusion/agent analysis.
CREATE TABLE IF NOT EXISTS customer_analysis_runs (
    username TEXT NOT NULL,
    customer_id BIGINT NOT NULL,
    id UUID NOT NULL,
    platform_id TEXT NOT NULL,
    model_revision BIGINT NOT NULL CHECK (model_revision > 0),
    replica TEXT NOT NULL,
    fence UUID NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('running','succeeded','cancelled','revoked','failed','lost','disconnected','local_fallback')),
    reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    lease_until TIMESTAMPTZ NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('fusion','agent')),
    leads TEXT NOT NULL DEFAULT '',
    source_batches JSONB CHECK (source_batches IS NULL OR jsonb_typeof(source_batches)='array'),
    PRIMARY KEY (username,customer_id,id)
);
CREATE INDEX IF NOT EXISTS idx_customer_analysis_active
    ON customer_analysis_runs (lease_until) WHERE status='running';
CREATE INDEX IF NOT EXISTS idx_customer_analysis_recent
    ON customer_analysis_runs (username,customer_id,created_at DESC);

CREATE TABLE IF NOT EXISTS customer_analysis_history (
    username TEXT NOT NULL,
    customer_id BIGINT NOT NULL,
    id UUID NOT NULL,
    platform_name TEXT NOT NULL,
    model TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    markdown TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('fusion','agent')),
    coverage JSONB,
    source_batches JSONB NOT NULL DEFAULT '[]',
    turns JSONB CHECK (turns IS NULL OR (jsonb_typeof(turns)='array' AND jsonb_array_length(turns)<=128)),
    session_round BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (username,customer_id,id)
);
CREATE INDEX IF NOT EXISTS idx_customer_analysis_recent
    ON customer_analysis_history (username,customer_id,created_at DESC,id DESC);

-- One persisted session per customer; authorized users of the customer share continuity.
CREATE TABLE IF NOT EXISTS customer_analysis_session (
    customer_id BIGINT PRIMARY KEY,
    conclusion TEXT NOT NULL DEFAULT '',
    turns JSONB NOT NULL DEFAULT '[]',
    members JSONB NOT NULL DEFAULT '[]',
    session_round BIGINT NOT NULL DEFAULT 0,
    leads TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'fusion',
    llm_error BOOLEAN NOT NULL DEFAULT FALSE,
    trust_stamp INTEGER NOT NULL DEFAULT 1,
    evidence_index JSONB,
    violations JSONB,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
