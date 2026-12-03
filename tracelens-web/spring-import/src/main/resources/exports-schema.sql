CREATE TABLE IF NOT EXISTS export_artifacts (
    artifact_id UUID PRIMARY KEY,
    request_id UUID NOT NULL,
    module TEXT NOT NULL,
    batch_key TEXT NOT NULL,
    created_by TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    metadata JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '24 hours',
    UNIQUE (created_by,request_id)
);
CREATE INDEX IF NOT EXISTS export_artifacts_expiry ON export_artifacts(expires_at);
