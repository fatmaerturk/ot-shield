-- Fast (protocol, function_code) lookups for the DPI "rare function code" rule.
--
-- The rule used to build a GLOBAL histogram with a GROUP BY over the whole
-- dpi_events table on every pcap upload - a full sequential scan of a
-- multi-GB, multi-million-row table that took ~2s warm and ~30s under real
-- load, dominating the upload time even for a 10-packet capture. It now asks,
-- per (protocol, function_code) present in the upload, "were there at least 3
-- earlier rows?" with a LIMIT 3 probe, which needs this index.
--
-- idx_dpi_events_protocol (protocol) is dropped: the composite index has
-- protocol as its leading column, so it serves every protocol-only filter
-- equally, and keeping the total index count unchanged keeps per-insert index
-- maintenance (the PCAP persist hot path) where it was.
CREATE INDEX IF NOT EXISTS idx_dpi_events_function ON dpi_events (protocol, function_code);
DROP INDEX IF EXISTS idx_dpi_events_protocol;

-- Multi-column statistics so the planner knows the real frequency of each
-- (protocol, function_code) combination. Without it, a rare combination of a
-- common protocol and a code that is common elsewhere is over-estimated, and a
-- LIMIT probe could be planned as a sequential scan that never finds 3 rows.
CREATE STATISTICS IF NOT EXISTS stx_dpi_events_proto_fc (mcv, ndistinct)
    ON protocol, function_code FROM dpi_events;
ALTER STATISTICS stx_dpi_events_proto_fc SET STATISTICS 500;
ANALYZE dpi_events;
