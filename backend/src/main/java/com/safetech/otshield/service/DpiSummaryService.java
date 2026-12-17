package com.safetech.otshield.service;

import com.safetech.otshield.dto.ObservedConnectionDTO;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.sql.Statement;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Durable rollup of {@code dpi_events} into per-(source, destination, protocol)
 * connection stats. Backs the Network Topology baseline edges and the protocol
 * chip counts, which were multi-second {@code GROUP BY} scans over the
 * ~2.3M-row {@code dpi_events} table on every page load. Reading the rollup
 * (a few hundred rows) is instant, and survives restarts - so the first
 * topology load after a redeploy is fast too, unlike an in-memory cache.
 *
 * <p>The rollup is maintained OFF the read path by a scheduled job guarded by a
 * cheap {@code COUNT(*)} on {@code dpi_events}: since ingestion is bursty, most
 * ticks are a no-op, and a full rebuild runs only after new events land. The
 * table self-heals from truth on every rebuild, so there is no incremental
 * bookkeeping to drift (and no coupling to the upload path).
 *
 * <p>The table is created here with {@code CREATE TABLE IF NOT EXISTS} rather
 * than via {@code schema.sql}, because production runs with
 * {@code spring.sql.init.mode=never}; doing it in application code means the
 * rollup exists and is populated on first boot everywhere.
 */
@Slf4j
@Service
public class DpiSummaryService {

    private static final String TABLE = "dpi_connection_summary";
    private static final String META_TABLE = "dpi_connection_summary_meta";

    private final JdbcTemplate jdbc;

    // Row count of dpi_events at the last rebuild. Ingestion is bursty, so most
    // scheduled ticks find it unchanged and skip the expensive GROUP BY.
    private volatile long lastBuiltCount = -1L;

    // All rebuilds run OFF the request/boot/scheduler threads on this single
    // worker, so the ~2.3s GROUP BY never blocks app startup or the shared task
    // scheduler. `pending` coalesces a burst of requests into at most one queued
    // rebuild beyond the one in flight.
    private final ExecutorService builder =
        Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "dpi-summary-builder");
            t.setDaemon(true);
            return t;
        });
    private final AtomicBoolean pending = new AtomicBoolean(false);

    public DpiSummaryService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostConstruct
    void init() {
        try {
            ensureTable();           // fast (CREATE TABLE IF NOT EXISTS) - safe to block boot
        } catch (Exception e) {
            log.warn("[dpi-summary] could not create the rollup table; topology falls back to the live GROUP BY", e);
        }
        requestRefresh();            // initial backfill runs in the background, not on the boot thread
        // Building an index over ~2.3M dpi_events rows takes seconds, so do it on
        // the builder thread, never on the boot thread.
        builder.submit(this::ensureEventIndexes);
    }

    /**
     * Ensure the index backing the "most recently decoded" packet feed exists.
     * The feed orders by {@code created_at DESC NULLS LAST, event_time DESC} and
     * polls every few seconds; without this index that is a full scan + top-N
     * sort over the whole table on each poll. Created in application code (not
     * schema.sql) because production runs {@code spring.sql.init.mode=never}.
     * Runs off the boot thread; the feed just falls back to a sort until it lands.
     */
    private void ensureEventIndexes() {
        try {
            jdbc.execute(
                "CREATE INDEX IF NOT EXISTS idx_dpi_events_created " +
                "ON dpi_events (created_at DESC NULLS LAST, event_time DESC)");
            log.info("[dpi-summary] ensured idx_dpi_events_created (decoded-packets feed)");
        } catch (Exception e) {
            log.warn("[dpi-summary] could not create idx_dpi_events_created; the decoded-packets feed falls back to a sort: {}",
                    e.getMessage());
        }
    }

    /** Safety-net keep-fresh. Non-blocking: hands off to the builder thread. */
    @Scheduled(fixedDelayString = "60000", initialDelayString = "15000")
    public void scheduledRefresh() {
        requestRefresh();
    }

    /**
     * Ask for a rebuild (e.g. right after a pcap ingest) without blocking the
     * caller. Coalesced and serialized on the builder thread; the COUNT guard in
     * {@link #refreshIfChanged()} makes a redundant request a cheap no-op.
     */
    public void requestRefresh() {
        if (!pending.compareAndSet(false, true)) return;   // a rebuild is already queued
        try {
            builder.submit(() -> {
                pending.set(false);                        // let the next request queue while we run
                try {
                    refreshIfChanged();
                } catch (Exception e) {
                    log.debug("[dpi-summary] refresh failed: {}", e.getMessage());
                }
            });
        } catch (RuntimeException e) {                      // executor shutting down
            pending.set(false);
        }
    }

    @PreDestroy
    void shutdown() {
        builder.shutdownNow();
    }

    private void ensureTable() {
        // One-row record of the dpi_events count the rollup was built from,
        // written in the same transaction as the rollup itself. Lets a restart
        // see the rollup is already current instead of redoing the full
        // GROUP BY (measured 2026-12-17: ~64s over 4.65M rows on every deploy).
        jdbc.execute(
            "CREATE TABLE IF NOT EXISTS " + META_TABLE + " (" +
            "  id               SMALLINT  PRIMARY KEY," +
            "  built_from_count BIGINT    NOT NULL," +
            "  built_at         TIMESTAMP NOT NULL)");
        jdbc.execute(
            "CREATE TABLE IF NOT EXISTS " + TABLE + " (" +
            "  source_ip      VARCHAR(64) NOT NULL," +
            "  destination_ip VARCHAR(64) NOT NULL," +
            "  protocol       VARCHAR(32) NOT NULL," +
            "  event_count    BIGINT      NOT NULL," +
            "  first_seen     TIMESTAMP," +
            "  last_seen      TIMESTAMP," +
            "  PRIMARY KEY (source_ip, destination_ip, protocol))");
    }

    /** Rebuild the rollup iff dpi_events grew/shrank since the last build (or the rollup is empty). */
    public synchronized void refreshIfChanged() {
        Long total = jdbc.queryForObject("SELECT COUNT(*) FROM dpi_events", Long.class);
        long t = (total == null) ? 0L : total;
        if (lastBuiltCount < 0) {
            // First check since boot: adopt the count the stored rollup was built
            // from, so an unchanged table skips the rebuild across restarts.
            lastBuiltCount = storedBuiltCount();
            if (t == lastBuiltCount && !isEmpty()) {
                log.info("[dpi-summary] rollup already current ({} dpi_events) - startup rebuild skipped", t);
                return;
            }
        }
        if (t == lastBuiltCount && !isEmpty()) return;
        rebuild(t);
        lastBuiltCount = t;
        log.info("[dpi-summary] rebuilt rollup from {} dpi_events", t);
    }

    /** dpi_events count recorded by the last committed rebuild, or -1 if none. */
    private long storedBuiltCount() {
        try {
            List<Long> rows = jdbc.queryForList(
                "SELECT built_from_count FROM " + META_TABLE + " WHERE id = 1", Long.class);
            return rows.isEmpty() || rows.get(0) == null ? -1L : rows.get(0);
        } catch (Exception e) {
            return -1L;   // no meta yet -> rebuild as before
        }
    }

    private boolean isEmpty() {
        try {
            Integer n = jdbc.queryForObject("SELECT COUNT(*) FROM " + TABLE, Integer.class);
            return n == null || n == 0;
        } catch (Exception e) {
            return true;
        }
    }

    /**
     * DELETE + INSERT…SELECT on ONE connection in ONE explicit transaction, so
     * readers never see the empty window between the two statements. Done via a
     * raw ConnectionCallback rather than @Transactional/TransactionTemplate
     * because the auto-configured JpaTransactionManager does not necessarily
     * bind the DataSource for plain JdbcTemplate ops to join.
     */
    private void rebuild(long builtFromCount) {
        jdbc.execute((java.sql.Connection con) -> {
            boolean prevAutoCommit = con.getAutoCommit();
            con.setAutoCommit(false);
            try (Statement st = con.createStatement()) {
                st.executeUpdate("DELETE FROM " + TABLE);
                st.executeUpdate(
                    "INSERT INTO " + TABLE +
                    "  (source_ip, destination_ip, protocol, event_count, first_seen, last_seen) " +
                    "SELECT source_ip, destination_ip, protocol, COUNT(*), MIN(event_time), MAX(event_time) " +
                    "FROM dpi_events " +
                    "WHERE source_ip IS NOT NULL AND destination_ip IS NOT NULL " +
                    "GROUP BY source_ip, destination_ip, protocol");
                // Recorded atomically with the rollup it describes. Under a
                // savepoint: if the meta write ever fails, the rollup still
                // commits and the next boot simply rebuilds as before.
                java.sql.Savepoint sp = con.setSavepoint();
                try {
                    st.executeUpdate(
                        "INSERT INTO " + META_TABLE + " (id, built_from_count, built_at) " +
                        "VALUES (1, " + builtFromCount + ", now()) " +
                        "ON CONFLICT (id) DO UPDATE SET built_from_count = EXCLUDED.built_from_count, " +
                        "built_at = EXCLUDED.built_at");
                } catch (java.sql.SQLException metaFail) {
                    con.rollback(sp);
                    log.debug("[dpi-summary] could not record build count: {}", metaFail.getMessage());
                }
                con.commit();
            } catch (java.sql.SQLException e) {
                con.rollback();
                throw e;
            } finally {
                con.setAutoCommit(prevAutoCommit);
            }
            return null;
        });
    }

    /** True once the rollup has rows; callers fall back to the live query otherwise. */
    public boolean isReady() {
        return !isEmpty();
    }

    /** Busiest connections first, capped. Backs the full-baseline observedConnections. */
    public List<ObservedConnectionDTO> connections(int limit) {
        return jdbc.query(
            "SELECT source_ip, destination_ip, protocol, event_count, first_seen, last_seen " +
            "FROM " + TABLE + " ORDER BY event_count DESC LIMIT ?",
            (rs, i) -> ObservedConnectionDTO.builder()
                .sourceIp(rs.getString(1))
                .destinationIp(rs.getString(2))
                .protocol(rs.getString(3))
                .count(rs.getLong(4))
                .firstSeen(toLdt(rs.getTimestamp(5)))
                .lastSeen(toLdt(rs.getTimestamp(6)))
                .build(),
            limit);
    }

    /** Protocol → total events, busiest first. Backs protocolCounts. */
    public List<Map<String, Object>> protocolCounts() {
        return jdbc.query(
            "SELECT protocol, SUM(event_count) AS c FROM " + TABLE + " GROUP BY protocol ORDER BY c DESC",
            (rs, i) -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("protocol", rs.getString(1));
                m.put("count", rs.getLong(2));
                return m;
            });
    }

    private static LocalDateTime toLdt(Timestamp ts) {
        return ts == null ? null : ts.toLocalDateTime();
    }
}
