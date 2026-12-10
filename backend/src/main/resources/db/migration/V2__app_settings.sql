-- Persist runtime settings so operator changes survive a restart (they were
-- in-memory only). Each row is one setting; value is JSON-encoded so scalar
-- types (string/boolean/number) round-trip. Idempotent.
CREATE TABLE IF NOT EXISTS app_settings (
    setting_key  VARCHAR(100) PRIMARY KEY,
    value        TEXT,
    updated_at   TIMESTAMP
);
