CREATE TABLE IF NOT EXISTS windows_analysis_history (
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    batch_id TEXT NOT NULL,
    id TEXT NOT NULL,
    platform_name TEXT NOT NULL,
    model TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    markdown TEXT NOT NULL,
    PRIMARY KEY (username, batch_id, id)
);
ALTER TABLE windows_analysis_history
    ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'single' CHECK (mode IN ('single','fusion')),
    ADD COLUMN IF NOT EXISTS coverage JSONB,
    ADD COLUMN IF NOT EXISTS source_batches JSONB NOT NULL DEFAULT '[]';
CREATE INDEX IF NOT EXISTS idx_windows_analysis_mode_recent
    ON windows_analysis_history (username, batch_id, mode, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS windows_analysis_runs (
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
CREATE INDEX IF NOT EXISTS idx_windows_analysis_active
    ON windows_analysis_runs (lease_until) WHERE status='running';

ALTER TABLE windows_analysis_runs
    ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'single' CHECK (mode IN ('single','fusion')),
    ADD COLUMN IF NOT EXISTS source_batches JSONB CHECK (source_batches IS NULL OR jsonb_typeof(source_batches)='array');
