CREATE TABLE IF NOT EXISTS middleware_analysis_history (
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    batch_id TEXT NOT NULL,
    id TEXT NOT NULL,
    platform_name TEXT NOT NULL,
    model TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    markdown TEXT NOT NULL,
    PRIMARY KEY (username, batch_id, id)
);
ALTER TABLE middleware_analysis_history
    ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'single' CHECK (mode = 'single');
CREATE INDEX IF NOT EXISTS idx_middleware_analysis_recent
    ON middleware_analysis_history (username, batch_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS middleware_analysis_runs (
    username TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    id UUID NOT NULL,
    platform_id TEXT NOT NULL,
    model_revision BIGINT NOT NULL CHECK (model_revision > 0),
    replica TEXT NOT NULL,
    fence UUID NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('running','succeeded','cancelled','revoked','failed','lost','disconnected')),
    reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    lease_until TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (username,batch_id,id)
);
CREATE INDEX IF NOT EXISTS idx_middleware_analysis_active
    ON middleware_analysis_runs (lease_until) WHERE status='running';
