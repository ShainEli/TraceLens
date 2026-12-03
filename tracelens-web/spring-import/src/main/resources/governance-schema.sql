CREATE TABLE IF NOT EXISTS batch_governance (
    module TEXT NOT NULL,
    batch_key TEXT NOT NULL,
    revision BIGINT NOT NULL DEFAULT 0,
    patch JSONB NOT NULL DEFAULT '{}',
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active','pending','deleted')),
    custody JSONB NOT NULL DEFAULT '{}',
    risk_request UUID,
    risk_until TIMESTAMPTZ,
    PRIMARY KEY (module,batch_key)
);
CREATE TABLE IF NOT EXISTS governance_request (
    module TEXT NOT NULL,
    batch_key TEXT NOT NULL,
    actor TEXT NOT NULL,
    request_id UUID NOT NULL,
    action TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    response JSONB,
    PRIMARY KEY (module,batch_key,actor,request_id)
);
CREATE SCHEMA IF NOT EXISTS retained;
CREATE TABLE IF NOT EXISTS retained.edr_tables (LIKE public.ev_edr_tables INCLUDING ALL);
