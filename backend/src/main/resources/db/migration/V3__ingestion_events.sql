-- Durable Live-Ingestion feed. Previously the ingestion monitor kept events in
-- memory only, so "Recent captures" and its counters reset on every restart and
-- diverged from the durable dpi_events (which the Decoded-packets window totals
-- count). Persisting one row per upload keeps the feed consistent across
-- restarts and in step with the DPI data. One row = one real /api/upload/pcap.
-- Idempotent.
CREATE TABLE IF NOT EXISTS ingestion_events (
    id             VARCHAR(64) PRIMARY KEY,
    ts             BIGINT      NOT NULL,   -- ingest time, epoch millis
    sensor_id      VARCHAR(128),
    host           VARCHAR(255),
    iface          VARCHAR(128),
    remote_ip      VARCHAR(64),
    filename       VARCHAR(512),
    bytes          BIGINT      NOT NULL DEFAULT 0,
    packets        INTEGER     NOT NULL DEFAULT 0,
    parsed         BOOLEAN     NOT NULL DEFAULT FALSE,
    new_assets     INTEGER     NOT NULL DEFAULT 0,
    new_anomalies  INTEGER     NOT NULL DEFAULT 0,
    protocols_csv  VARCHAR(512)
);

-- The feed is always read newest-first and windowed by ingest time.
CREATE INDEX IF NOT EXISTS idx_ingestion_events_ts ON ingestion_events (ts DESC);
