ALTER TABLE windows_analysis_history DROP CONSTRAINT IF EXISTS windows_analysis_history_mode_check;
ALTER TABLE windows_analysis_history ADD CONSTRAINT windows_analysis_history_mode_check
    CHECK (mode IN ('single','fusion','tier1','tier2'));
ALTER TABLE windows_analysis_history
    ADD COLUMN IF NOT EXISTS turns JSONB CHECK (turns IS NULL OR (jsonb_typeof(turns)='array' AND jsonb_array_length(turns)<=128));
ALTER TABLE windows_analysis_runs DROP CONSTRAINT IF EXISTS windows_analysis_runs_mode_check;
ALTER TABLE windows_analysis_runs ADD CONSTRAINT windows_analysis_runs_mode_check
    CHECK (mode IN ('single','fusion','tier1','tier2'));
ALTER TABLE windows_analysis_runs DROP CONSTRAINT IF EXISTS windows_analysis_runs_status_check;
ALTER TABLE windows_analysis_runs ADD CONSTRAINT windows_analysis_runs_status_check
    CHECK (status IN ('running','succeeded','cancelled','revoked','failed','lost','disconnected','local_fallback'));
