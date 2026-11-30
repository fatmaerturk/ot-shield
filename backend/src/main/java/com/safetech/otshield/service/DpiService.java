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

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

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

    // ------------------------------------------------------------------
    // List / search
    // ------------------------------------------------------------------

    /**
     * Flexible search - any filter may be null to mean "don't constrain".
     * {@code ip} matches either src OR dst (node-centric view).
     */
    public Page<DpiEventDTO> search(String sourceIp, String destinationIp, String ip,
                                     String protocol, String pduKind,
                                     LocalDateTime from, LocalDateTime to,
                                     int page, int size) {
        Pageable pageable = PageRequest.of(page, size);
        Page<DpiEvent> events = repository.search(
                emptyToNull(sourceIp),
                emptyToNull(destinationIp),
                emptyToNull(ip),
                emptyToNull(protocol),
                emptyToNull(pduKind),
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
        int cap = Math.max(1, Math.min(limit, 500));
        return repository.findRecent(emptyToNull(protocol), PageRequest.of(0, cap))
                .stream().map(e -> DpiEventDTO.fromEntity(e, false)).toList();
    }

    public Optional<DpiEventDTO> findById(String id) {
        return repository.findById(id).map(e -> DpiEventDTO.fromEntity(e, true));
    }

    // ------------------------------------------------------------------
    // Aggregations - "function-code histograms" that drive the rare-command
    // badge on the topology edge tooltip and the DPI modal.
    // ------------------------------------------------------------------

    public List<FunctionCodeStatDTO> functionCodeStats(String sourceIp, String destinationIp,
                                                       LocalDateTime from, LocalDateTime to) {
        List<Object[]> rows = repository.functionCodeStats(
                emptyToNull(sourceIp), emptyToNull(destinationIp), from, to);
        return rows.stream().map(DpiService::toStatDTO).toList();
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

    // The full-baseline observedConnections query (no time window) is a GROUP BY
    // over the whole dpi_events table (millions of rows) - ~2.2s even warm - and
    // backs the Network Topology page load + its 30s live poll. The edges are
    // structural and change slowly, so the unbounded (from==null && to==null)
    // case is cached briefly. Time-windowed calls ride idx_dpi_events_time and
    // stay fast, so they are never cached.
    private static final long OBSERVED_CONN_CACHE_TTL_MS = 60_000L;
    private volatile List<ObservedConnectionDTO> observedConnCache = null;
    private volatile int observedConnCacheLimit = -1;
    private volatile long observedConnCacheAt = 0L;

    public List<ObservedConnectionDTO> observedConnections(LocalDateTime from, LocalDateTime to) {
        return observedConnections(from, to, MAX_OBSERVED_CONNECTIONS);
    }

    public List<ObservedConnectionDTO> observedConnections(LocalDateTime from, LocalDateTime to, int limit) {
        int capped = (limit <= 0 || limit > MAX_OBSERVED_CONNECTIONS) ? MAX_OBSERVED_CONNECTIONS : limit;
        boolean fullBaseline = (from == null && to == null);
        if (fullBaseline) {
            List<ObservedConnectionDTO> cached = observedConnCache;
            if (cached != null && observedConnCacheLimit == capped
                    && (System.currentTimeMillis() - observedConnCacheAt) < OBSERVED_CONN_CACHE_TTL_MS) {
                return cached;
            }
        }
        List<Object[]> rows = repository.observedConnections(from, to, PageRequest.of(0, capped));
        List<ObservedConnectionDTO> result = rows.stream().map(DpiService::toConnectionDTO).toList();
        if (fullBaseline) {
            observedConnCache = result;
            observedConnCacheLimit = capped;
            observedConnCacheAt = System.currentTimeMillis();
        }
        return result;
    }

    // The protocol-chip list is a GROUP BY over the whole dpi_events table
    // (millions of rows). The UI polls it every 15s but it changes only when a
    // brand-new protocol is ingested, so a short TTL cache turns most polls into
    // a no-op instead of a repeated full scan. Volatile ref swapped atomically.
    private static final long PROTOCOL_CACHE_TTL_MS = 60_000L;
    private volatile List<java.util.Map<String, Object>> protocolCache = null;
    private volatile long protocolCacheAt = 0L;

    /**
     * Distinct protocols in the whole DPI stream with event counts, busiest
     * first. Lets the UI offer every ingested protocol as a filter chip even
     * when the latest page of rows is dominated by one protocol. Cached for
     * {@value #PROTOCOL_CACHE_TTL_MS} ms (see note above).
     */
    public List<java.util.Map<String, Object>> protocolCounts() {
        List<java.util.Map<String, Object>> cached = protocolCache;
        if (cached != null && (System.currentTimeMillis() - protocolCacheAt) < PROTOCOL_CACHE_TTL_MS) {
            return cached;
        }
        List<java.util.Map<String, Object>> fresh = repository.protocolCounts().stream()
                .map(r -> {
                    java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
                    m.put("protocol", asString(r, 0));
                    m.put("count", asLong(r, 1));
                    return m;
                })
                .toList();
        protocolCache = fresh;
        protocolCacheAt = System.currentTimeMillis();
        return fresh;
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
