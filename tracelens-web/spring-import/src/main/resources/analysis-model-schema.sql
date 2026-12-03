CREATE TABLE IF NOT EXISTS analysis_models (
    platform_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    model TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    revision BIGINT NOT NULL DEFAULT 1
);
ALTER TABLE analysis_models ADD COLUMN IF NOT EXISTS base_url TEXT;
ALTER TABLE analysis_models ADD COLUMN IF NOT EXISTS secret_ciphertext TEXT;
ALTER TABLE analysis_models ADD COLUMN IF NOT EXISTS is_default BOOLEAN NOT NULL DEFAULT FALSE;
INSERT INTO analysis_models(platform_id,name,model)
VALUES ('fast','Fast','fast'), ('hold','Hold','hold'), ('fail-before','Fail before output','fail-before'),
       ('fail-after','Fail after output','fail-after'), ('empty','Empty response','empty'),
       ('double-fail','Both transports fail','double-fail'), ('lost','Owner loss','lost')
ON CONFLICT (platform_id) DO NOTHING;
