package com.safetech.otshield.service;

import com.safetech.otshield.dto.ObservedConnectionDTO;
import jakarta.annotation.PostConstruct;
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

    private final JdbcTemplate jdbc;

    // Row count of dpi_events at the last rebuild. Ingestion is bursty, so most
    // scheduled ticks find it unchanged and skip the expensive GROUP BY.
    private volatile long lastBuiltCount = -1L;

    public DpiSummaryService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostConstruct
    void init() {
        try {
            ensureTable();
            refreshIfChanged();
        } catch (Exception e) {
            log.warn("[dpi-summary] initial build failed; topology falls back to the live GROUP BY", e);
        }
    }

    /** Keep the rollup fresh in the background. Cheap guard; rebuild only on change. */
    @Scheduled(fixedDelayString = "60000", initialDelayString = "60000")
    public void scheduledRefresh() {
        try {
            refreshIfChanged();
        } catch (Exception e) {
            log.debug("[dpi-summary] scheduled refresh skipped: {}", e.getMessage());
        }
    }

    private void ensureTable() {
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
        if (t == lastBuiltCount && !isEmpty()) return;
        rebuild();
        lastBuiltCount = t;
        log.info("[dpi-summary] rebuilt rollup from {} dpi_events", t);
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
    private void rebuild() {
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
