package com.safetech.otshield.service;

import com.safetech.otshield.dto.DpiEventDTO;
import com.safetech.otshield.dto.FunctionCodeStatDTO;
import com.safetech.otshield.dto.ObservedConnectionDTO;
import com.safetech.otshield.model.DpiEvent;
import com.safetech.otshield.repository.DpiEventRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Read-oriented façade over {@link DpiEventRepository}. This is the backend of
 * the Network Topology edge/node detail panels and of the Dashboard DPI modal.
 *
 * <p>Everything here is strictly query; event creation happens via
 * {@link PcapAnalysisService#analyzePcapFile(String)} after the dissectors run.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DpiService {

    private final DpiEventRepository repository;
    private final DpiSummaryService summaryService;

    // ------------------------------------------------------------------
    // List / search
    // ------------------------------------------------------------------

    /**
     * Flexible search - any filter may be null to mean "don't constrain".
     * {@code ip} matches either src OR dst (node-centric view).
     */
    public Page<DpiEventDTO> search(String sourceIp, String destinationIp, String ip,
                                     String protocol, String pduKind, String pcapSessionId,
                                     LocalDateTime from, LocalDateTime to,
                                     int page, int size) {
        Pageable pageable = PageRequest.of(page, size);
        Page<DpiEvent> events = repository.search(
                emptyToNull(sourceIp),
                emptyToNull(destinationIp),
                emptyToNull(ip),
                emptyToNull(protocol),
                emptyToNull(pduKind),
                emptyToNull(pcapSessionId),
                from, to, pageable);
        return events.map(e -> DpiEventDTO.fromEntity(e, false));
    }

    /**
     * Latest events (optionally one protocol), newest first, WITHOUT a total
     * count. Backs the live "Decoded packets" feed, which polls frequently but
     * only renders the rows - so paying for a {@code COUNT(*)} over millions of
     * {@code dpi_events} on every poll was pure waste. Capped for safety.
     */
    public List<DpiEventDTO> recent(String protocol, int limit) {
        return recent(protocol, limit, 0L);
    }

    /**
     * As {@link #recent(String, int)} but bounded to events persisted at or after
     * {@code sinceMs} (epoch millis; {@code <= 0} means no lower bound). The bound
     * is on {@code createdAt} (ingest time), so it lines up with the Live
     * Ingestion window selector - which is ingest-time based - rather than the
     * pcap's own capture timestamps.
     */
    public List<DpiEventDTO> recent(String protocol, int limit, long sinceMs) {
        int cap = Math.max(1, Math.min(limit, 500));
        // Projected query: selects only the scalar DTO columns, so the heavy
        // dpi_fields_json TEXT is never read for this 5s-polled feed.
        if (sinceMs > 0) {
            LocalDateTime since = LocalDateTime.ofInstant(Instant.ofEpochMilli(sinceMs), ZoneId.systemDefault());
            return repository.findRecentProjectedSince(emptyToNull(protocol), since, PageRequest.of(0, cap));
        }
        return repository.findRecentProjected(emptyToNull(protocol), PageRequest.of(0, cap));
    }

    public Optional<DpiEventDTO> findById(String id) {
        return repository.findById(id).map(e -> DpiEventDTO.fromEntity(e, true));
    }

    // ------------------------------------------------------------------
    // Aggregations - "function-code histograms" that drive the rare-command
    // badge on the topology edge tooltip and the DPI modal.
    // ------------------------------------------------------------------

    public List<FunctionCodeStatDTO> functionCodeStats(String sourceIp, String destinationIp,
                                                       String pcapSessionId,
                                                       LocalDateTime from, LocalDateTime to) {
        List<Object[]> rows = repository.functionCodeStats(
                emptyToNull(sourceIp), emptyToNull(destinationIp), emptyToNull(pcapSessionId), from, to);
        return rows.stream().map(DpiService::toStatDTO).toList();
    }

    /**
     * Count summary (writes / reads / exceptions / protocols / total) over the
     * same scope as {@link #search} / {@link #functionCodeStats}. These are the
     * whole-capture figures behind the Dashboard DPI card's KPI row, so it no
     * longer counts only a recent sample.
     */
    public Map<String, Long> countsSummary(String sourceIp, String destinationIp, String pcapSessionId,
                                           LocalDateTime from, LocalDateTime to) {
        List<Object[]> rows = repository.countsSummary(
                emptyToNull(sourceIp), emptyToNull(destinationIp), emptyToNull(pcapSessionId), from, to);
        Object[] r = rows.isEmpty() ? new Object[]{0L, 0L, 0L, 0L, 0L} : rows.get(0);
        Map<String, Long> out = new LinkedHashMap<>();
        out.put("writes", asLong(r[0]));
        out.put("reads", asLong(r[1]));
        out.put("exceptions", asLong(r[2]));
        out.put("protocolCount", asLong(r[3]));
        out.put("total", asLong(r[4]));
        return out;
    }

    // ------------------------------------------------------------------
    // Decoded-packets window stats (real cumulative totals, cached)
    // ------------------------------------------------------------------

    /** TTL for the window-stats cache: the panel polls every 5s but these are
     *  COUNT/DISTINCT over the large dpi_events table, so recompute at most once
     *  a minute per (protocol, window-bucket). */
    private static final long WINDOW_STATS_TTL_MS = 60_000L;
    private record CachedStats(long at, Map<String, Long> value) {}
    private final Map<String, CachedStats> windowStatsCache = new ConcurrentHashMap<>();

    /**
     * Real cumulative {total, writes, exceptions, endpoints} for the "Decoded
     * packets" stat tiles, bounded to the selected ingestion window
     * ({@code sinceMs} epoch millis on {@code createdAt}; {@code <= 0} = all).
     * Cached for {@link #WINDOW_STATS_TTL_MS} so the 5s poll never hammers the
     * COUNT/DISTINCT over millions of rows. "endpoints" is the distinct IP set
     * across source and destination.
     */
    public Map<String, Long> windowStats(String protocol, long sinceMs) {
        String proto = emptyToNull(protocol);
        long now = System.currentTimeMillis();
        // Bucket the advancing cutoff to the TTL so a steadily-moving sinceMs
        // still lands on the same cache entry within the window.
        long bucket = sinceMs > 0 ? sinceMs / WINDOW_STATS_TTL_MS : 0L;
        String key = (proto == null ? "*" : proto) + "|" + bucket;
        CachedStats hit = windowStatsCache.get(key);
        if (hit != null && (now - hit.at()) < WINDOW_STATS_TTL_MS) {
            return hit.value();
        }
        LocalDateTime since = sinceMs > 0
                ? LocalDateTime.ofInstant(Instant.ofEpochMilli(sinceMs), ZoneId.systemDefault())
                : null;
        List<Object[]> rows = repository.windowStats(proto, since);
        Object[] r = rows.isEmpty() ? new Object[]{0L, 0L, 0L} : rows.get(0);
        Set<String> endpoints = new HashSet<>(repository.distinctSourcesSince(proto, since));
        endpoints.addAll(repository.distinctDestinationsSince(proto, since));
        Map<String, Long> out = new LinkedHashMap<>();
        out.put("total", asLong(r[0]));
        out.put("writes", asLong(r[1]));
        out.put("exceptions", asLong(r[2]));
        out.put("endpoints", (long) endpoints.size());
        windowStatsCache.put(key, new CachedStats(now, out));
        // Keep the cache from growing unbounded across many window buckets.
        if (windowStatsCache.size() > 64) {
            windowStatsCache.entrySet().removeIf(e -> (now - e.getValue().at()) >= WINDOW_STATS_TTL_MS);
        }
        return out;
    }

    private static long asLong(Object o) {
        return (o instanceof Number n) ? n.longValue() : 0L;
    }

    public List<FunctionCodeStatDTO> functionCodeStatsForNode(String ip,
                                                              LocalDateTime from, LocalDateTime to) {
        if (ip == null || ip.isBlank()) return List.of();
        List<Object[]> rows = repository.functionCodeStatsForNode(ip, from, to);
        return rows.stream().map(DpiService::toStatDTO).toList();
    }

    public List<Object[]> writeCommsSummary(LocalDateTime from, LocalDateTime to) {
        return repository.writeCommsSummary(from, to);
    }

    /**
     * Every distinct src↔dst pair observed in the DPI stream, projected onto
     * the topology-friendly DTO. Feeds the real baseline edges on the Network
     * Topology page.
     */
    /**
     * Hard cap on how many distinct src↔dst↔protocol pairs we ever return.
     * Without it a multi-hundred-thousand-event capture can produce thousands
     * of pairs - a huge payload and an unreadable "hairball" on the topology
     * graph. The rows come back ordered by COUNT DESC, so the cap keeps the
     * busiest (most representative) conversations.
     */
    private static final int MAX_OBSERVED_CONNECTIONS = 2000;

    public List<ObservedConnectionDTO> observedConnections(LocalDateTime from, LocalDateTime to) {
        return observedConnections(from, to, MAX_OBSERVED_CONNECTIONS);
    }

    public List<ObservedConnectionDTO> observedConnections(LocalDateTime from, LocalDateTime to, int limit) {
        int capped = (limit <= 0 || limit > MAX_OBSERVED_CONNECTIONS) ? MAX_OBSERVED_CONNECTIONS : limit;
        // The unbounded baseline (Network Topology page load + 30s live poll) is
        // served from the dpi_connection_summary rollup - a few hundred rows -
        // instead of a multi-second GROUP BY over the whole dpi_events table.
        // Time-windowed calls (live scrubber) ride idx_dpi_events_time and stay
        // fast, so they still hit dpi_events directly.
        if (from == null && to == null && summaryService.isReady()) {
            return summaryService.connections(capped);
        }
        List<Object[]> rows = repository.observedConnections(from, to, PageRequest.of(0, capped));
        return rows.stream().map(DpiService::toConnectionDTO).toList();
    }

    /**
     * Distinct protocols in the whole DPI stream with event counts, busiest
     * first. Lets the UI offer every ingested protocol as a filter chip even
     * when the latest page of rows is dominated by one protocol. Derived from
     * the {@code dpi_connection_summary} rollup (instant); falls back to the
     * live GROUP BY over {@code dpi_events} only until the rollup is first built.
     */
    public List<java.util.Map<String, Object>> protocolCounts() {
        if (summaryService.isReady()) {
            return summaryService.protocolCounts();
        }
        return repository.protocolCounts().stream()
                .map(r -> {
                    java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
                    m.put("protocol", asString(r, 0));
                    m.put("count", asLong(r, 1));
                    return m;
                })
                .toList();
    }

    private static ObservedConnectionDTO toConnectionDTO(Object[] row) {
        return ObservedConnectionDTO.builder()
                .sourceIp(asString(row, 0))
                .destinationIp(asString(row, 1))
                .protocol(asString(row, 2))
                .count(asLong(row, 3))
                .firstSeen(asLocalDateTime(row, 4))
                .lastSeen(asLocalDateTime(row, 5))
                .build();
    }

    /** Coerce a grouped-query timestamp column (MIN/MAX eventTime) to LocalDateTime. */
    private static LocalDateTime asLocalDateTime(Object[] row, int i) {
        if (row == null || row.length <= i || row[i] == null) return null;
        Object v = row[i];
        if (v instanceof LocalDateTime ldt) return ldt;
        if (v instanceof java.sql.Timestamp ts) return ts.toLocalDateTime();
        if (v instanceof java.time.Instant inst) {
            return LocalDateTime.ofInstant(inst, java.time.ZoneId.systemDefault());
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static FunctionCodeStatDTO toStatDTO(Object[] row) {
        return FunctionCodeStatDTO.builder()
                .protocol(asString(row, 0))
                .functionCode(asString(row, 1))
                .functionName(asString(row, 2))
                .count(asLong(row, 3))
                .build();
    }

    private static String asString(Object[] row, int i) {
        return row != null && row.length > i && row[i] != null ? row[i].toString() : null;
    }

    private static long asLong(Object[] row, int i) {
        if (row == null || row.length <= i || row[i] == null) return 0L;
        if (row[i] instanceof Number n) return n.longValue();
        try { return Long.parseLong(row[i].toString()); } catch (NumberFormatException e) { return 0L; }
    }

    private static String emptyToNull(String s) {
        return s == null || s.isBlank() ? null : s;
    }
}
