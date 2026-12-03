CREATE TABLE IF NOT EXISTS tasks (
    id UUID PRIMARY KEY,
    kind TEXT NOT NULL,
    module TEXT NOT NULL DEFAULT '',
    batch_id UUID,
    status TEXT NOT NULL DEFAULT 'pending',
    progress INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    result JSONB,
    error TEXT,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
);
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS src_path TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS src_key TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS claimed_by TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS spring2_request_key TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS spring2_size BIGINT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS spring2_sha256 TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS spring2_lease_until TIMESTAMPTZ;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS spring2_replica TEXT;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS spring2_attempt_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS spring2_rule_snapshot TEXT;

CREATE TABLE IF NOT EXISTS middleware_rule_revision (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    revision BIGINT NOT NULL
);
INSERT INTO middleware_rule_revision(singleton,revision) VALUES (TRUE,0) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS middleware_rules (
    id BIGSERIAL PRIMARY KEY,
    pattern TEXT NOT NULL,
    time_format TEXT NOT NULL,
    middleware_type TEXT NOT NULL,
    enabled BOOLEAN NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_spring2_module_request
    ON tasks (module, created_by, spring2_request_key) WHERE kind = 'spring2';
DROP INDEX IF EXISTS idx_tasks_spring2_request;
CREATE INDEX IF NOT EXISTS idx_tasks_spring2_module_queue
    ON tasks (module, status, created_at, id) WHERE kind = 'spring2';
CREATE INDEX IF NOT EXISTS idx_tasks_spring2_module_running
    ON tasks (module, created_by, spring2_lease_until) WHERE kind = 'spring2' AND status = 'running';
