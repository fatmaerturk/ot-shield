package com.safetech.otshield.repository;

import com.safetech.otshield.dto.DpiEventDTO;
import com.safetech.otshield.model.DpiEvent;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Query API for {@link DpiEvent}. Typical access patterns:
 * <ul>
 *   <li>"last N events for a given src↔dst pair in a time window" - drives
 *       the Network Topology edge detail panel.</li>
 *   <li>"all events touching an IP" - drives the node detail panel.</li>
 *   <li>"function-code histogram" - drives the 'rare command' badge on the
 *       topology edge tooltip.</li>
 * </ul>
 */
@Repository
public interface DpiEventRepository extends JpaRepository<DpiEvent, String> {

    // --- Filtered searches --------------------------------------------------

    Page<DpiEvent> findBySourceIpAndDestinationIpOrderByEventTimeDesc(
            String sourceIp, String destinationIp, Pageable pageable);

    Page<DpiEvent> findByProtocolOrderByEventTimeDesc(String protocol, Pageable pageable);

    Page<DpiEvent> findByEventTimeBetweenOrderByEventTimeDesc(
            LocalDateTime start, LocalDateTime end, Pageable pageable);

    /**
     * Flexible filter - any parameter may be null to skip that clause. Ordered
     * by event_time desc so paging gives "most recent first".
     *
     * <p><b>Why the {@code CAST(... AS string/timestamp)} wrappers:</b> on
     * PostgreSQL, passing a raw {@code NULL} bind to both an {@code IS NULL}
     * test <i>and</i> a typed comparison in the same statement makes the
     * planner unable to infer the parameter's type, failing with
     * "could not determine data type of parameter $N". Casting makes the
     * expected SQL type explicit and lets PG plan the query correctly even
     * when the value is null.
     */
    @Query("""
            SELECT e FROM DpiEvent e WHERE
              (CAST(:sourceIp AS string) IS NULL OR e.sourceIp = :sourceIp) AND
              (CAST(:destinationIp AS string) IS NULL OR e.destinationIp = :destinationIp) AND
              (CAST(:ip AS string) IS NULL OR e.sourceIp = :ip OR e.destinationIp = :ip) AND
              (CAST(:protocol AS string) IS NULL OR e.protocol = :protocol) AND
              (CAST(:pduKind AS string) IS NULL OR e.pduKind = :pduKind) AND
              (CAST(:pcapSessionId AS string) IS NULL OR e.pcapSessionId = :pcapSessionId) AND
              (CAST(:from AS timestamp) IS NULL OR e.eventTime >= :from) AND
              (CAST(:to AS timestamp) IS NULL OR e.eventTime <= :to)
            ORDER BY e.eventTime DESC
            """)
    Page<DpiEvent> search(
            @Param("sourceIp") String sourceIp,
            @Param("destinationIp") String destinationIp,
            @Param("ip") String ip,
            @Param("protocol") String protocol,
            @Param("pduKind") String pduKind,
            @Param("pcapSessionId") String pcapSessionId,
            @Param("from") LocalDateTime from,
            @Param("to") LocalDateTime to,
            Pageable pageable
    );

    /**
     * Latest events (optionally one protocol), <b>most recently decoded first</b>,
     * with NO total count. Returning a {@link List} instead of a {@link Page}
     * skips Spring Data's {@code COUNT(*)} companion query, which on a
     * multi-million-row {@code dpi_events} table is a full index scan
     * (~hundreds of ms) the live "Decoded packets" feed polls every few seconds
     * but never uses. The LIMIT comes from the {@link Pageable}.
     *
     * <p><b>Order by {@code createdAt}, not {@code eventTime}.</b> {@code eventTime}
     * is the packet's capture timestamp inside the pcap, which for an uploaded
     * capture is historical - so ordering by it buries a freshly decoded pcap
     * under older uploads whose packets happen to carry newer capture times, and
     * the "en son çözümlenen pcap" never appears at the top. {@code createdAt} is
     * the ingest/decode time, so newest-decoded sorts first. {@code NULLS LAST}
     * guards legacy rows written before the column existed; the {@code eventTime}
     * tie-break keeps one upload's packets in capture order. Rides
     * {@code idx_dpi_events_created} (created by {@code DpiSummaryService}).
     */
    @Query("""
            SELECT e FROM DpiEvent e
            WHERE (CAST(:protocol AS string) IS NULL OR e.protocol = :protocol)
            ORDER BY e.createdAt DESC NULLS LAST, e.eventTime DESC
            """)
    List<DpiEvent> findRecent(@Param("protocol") String protocol, Pageable pageable);

    /**
     * Same as {@link #findRecent} but projected straight into the list DTO so the
     * heavy {@code dpi_fields_json} TEXT column is never read. Backs the 5s-polled
     * "Decoded packets" feed over the 2.3M-row table.
     */
    @Query("""
            SELECT new com.safetech.otshield.dto.DpiEventDTO(
              e.id, e.eventTime, e.sourceIp, e.destinationIp, e.sourcePort, e.destinationPort,
              e.protocol, e.functionCode, e.functionName, e.pduKind, e.isWrite, e.isException,
              e.registerAddress, e.area, e.value, e.summary, e.pcapSessionId)
            FROM DpiEvent e
            WHERE (CAST(:protocol AS string) IS NULL OR e.protocol = :protocol)
            ORDER BY e.createdAt DESC NULLS LAST, e.eventTime DESC
            """)
    List<DpiEventDTO> findRecentProjected(@Param("protocol") String protocol, Pageable pageable);

    /**
     * Same as {@link #findRecentProjected} but bounded to events ingested at or
     * after {@code since} (on {@code createdAt}, the persist/ingest time) so the
     * "Decoded packets" feed can track the Live Ingestion window selector. A
     * separate method - rather than a nullable {@code :since} with {@code IS NULL}
     * - keeps the bind type unambiguous on PostgreSQL and preserves the no-bound
     * query (which still surfaces any null-createdAt legacy rows).
     */
    @Query("""
            SELECT new com.safetech.otshield.dto.DpiEventDTO(
              e.id, e.eventTime, e.sourceIp, e.destinationIp, e.sourcePort, e.destinationPort,
              e.protocol, e.functionCode, e.functionName, e.pduKind, e.isWrite, e.isException,
              e.registerAddress, e.area, e.value, e.summary, e.pcapSessionId)
            FROM DpiEvent e
            WHERE (CAST(:protocol AS string) IS NULL OR e.protocol = :protocol)
              AND e.createdAt >= :since
            ORDER BY e.createdAt DESC NULLS LAST, e.eventTime DESC
            """)
    List<DpiEventDTO> findRecentProjectedSince(@Param("protocol") String protocol,
                                               @Param("since") LocalDateTime since,
                                               Pageable pageable);

    // --- Aggregations -------------------------------------------------------

    /**
     * Function-code histogram per (protocol, function_code) for a specific
     * src↔dst pair. Returns rows of [protocol, function_code, function_name, count].
     */
    @Query("""
            SELECT e.protocol, e.functionCode, e.functionName, COUNT(e)
            FROM DpiEvent e
            WHERE (CAST(:sourceIp AS string) IS NULL OR e.sourceIp = :sourceIp)
              AND (CAST(:destinationIp AS string) IS NULL OR e.destinationIp = :destinationIp)
              AND (CAST(:pcapSessionId AS string) IS NULL OR e.pcapSessionId = :pcapSessionId)
              AND (CAST(:from AS timestamp) IS NULL OR e.eventTime >= :from)
              AND (CAST(:to AS timestamp) IS NULL OR e.eventTime <= :to)
              AND e.functionCode IS NOT NULL
            GROUP BY e.protocol, e.functionCode, e.functionName
            ORDER BY COUNT(e) DESC
            """)
    List<Object[]> functionCodeStats(
            @Param("sourceIp") String sourceIp,
            @Param("destinationIp") String destinationIp,
            @Param("pcapSessionId") String pcapSessionId,
            @Param("from") LocalDateTime from,
            @Param("to") LocalDateTime to
    );

    /**
     * Single-row count summary over the SAME scope as {@link #search} /
     * {@link #functionCodeStats}: write PDUs, read PDUs, exception PDUs, the
     * number of distinct protocols and the total PDU count. Lets the Dashboard
     * DPI card show counters over the WHOLE capture instead of only a recent
     * sample. Returns one row of [writes, reads, exceptions, protocols, total];
     * callers take {@code get(0)} (an all-zero row if nothing matched).
     */
    @Query("""
            SELECT
              SUM(CASE WHEN e.isWrite = true THEN 1L ELSE 0L END),
              SUM(CASE WHEN (e.isWrite = false OR e.isWrite IS NULL) AND e.pduKind = 'read' THEN 1L ELSE 0L END),
              SUM(CASE WHEN e.isException = true THEN 1L ELSE 0L END),
              COUNT(DISTINCT e.protocol),
              COUNT(e)
            FROM DpiEvent e
            WHERE (CAST(:sourceIp AS string) IS NULL OR e.sourceIp = :sourceIp)
              AND (CAST(:destinationIp AS string) IS NULL OR e.destinationIp = :destinationIp)
              AND (CAST(:pcapSessionId AS string) IS NULL OR e.pcapSessionId = :pcapSessionId)
              AND (CAST(:from AS timestamp) IS NULL OR e.eventTime >= :from)
              AND (CAST(:to AS timestamp) IS NULL OR e.eventTime <= :to)
            """)
    List<Object[]> countsSummary(
            @Param("sourceIp") String sourceIp,
            @Param("destinationIp") String destinationIp,
            @Param("pcapSessionId") String pcapSessionId,
            @Param("from") LocalDateTime from,
            @Param("to") LocalDateTime to
    );

    /**
     * Real cumulative [total, writes, exceptions] for the "Decoded packets"
     * stat tiles, bounded to events ingested at or after {@code since} (on
     * {@code createdAt}, matching the Live Ingestion window selector). Unlike the
     * row feed this is a true count, not the capped 120-row sample - callers
     * cache it (COUNT over the large table), since the panel polls every 5s.
     */
    @Query("""
            SELECT COUNT(e),
              SUM(CASE WHEN e.isWrite = true THEN 1L ELSE 0L END),
              SUM(CASE WHEN e.isException = true THEN 1L ELSE 0L END)
            FROM DpiEvent e
            WHERE (CAST(:protocol AS string) IS NULL OR e.protocol = :protocol)
              AND (CAST(:since AS timestamp) IS NULL OR e.createdAt >= :since)
            """)
    List<Object[]> windowStats(@Param("protocol") String protocol, @Param("since") LocalDateTime since);

    /** Distinct source IPs in the window (unioned with destinations for the endpoint count). */
    @Query("""
            SELECT DISTINCT e.sourceIp FROM DpiEvent e
            WHERE (CAST(:protocol AS string) IS NULL OR e.protocol = :protocol)
              AND (CAST(:since AS timestamp) IS NULL OR e.createdAt >= :since)
            """)
    List<String> distinctSourcesSince(@Param("protocol") String protocol, @Param("since") LocalDateTime since);

    /** Distinct destination IPs in the window (unioned with sources for the endpoint count). */
    @Query("""
            SELECT DISTINCT e.destinationIp FROM DpiEvent e
            WHERE (CAST(:protocol AS string) IS NULL OR e.protocol = :protocol)
              AND (CAST(:since AS timestamp) IS NULL OR e.createdAt >= :since)
            """)
    List<String> distinctDestinationsSince(@Param("protocol") String protocol, @Param("since") LocalDateTime since);

    /**
     * Function-code histogram for every PDU touching a given IP (as source or
     * destination). Used when the user clicks a single node.
     */
    @Query("""
            SELECT e.protocol, e.functionCode, e.functionName, COUNT(e)
            FROM DpiEvent e
            WHERE (e.sourceIp = :ip OR e.destinationIp = :ip)
              AND (CAST(:from AS timestamp) IS NULL OR e.eventTime >= :from)
              AND (CAST(:to AS timestamp) IS NULL OR e.eventTime <= :to)
              AND e.functionCode IS NOT NULL
            GROUP BY e.protocol, e.functionCode, e.functionName
            ORDER BY COUNT(e) DESC
            """)
    List<Object[]> functionCodeStatsForNode(
            @Param("ip") String ip,
            @Param("from") LocalDateTime from,
            @Param("to") LocalDateTime to
    );

    /**
     * Distinct src↔dst pairs with write activity in a window - feeds the
     * "suspicious writes" heuristic.
     */
    @Query("""
            SELECT e.sourceIp, e.destinationIp, e.protocol, COUNT(e)
            FROM DpiEvent e
            WHERE e.isWrite = true
              AND (CAST(:from AS timestamp) IS NULL OR e.eventTime >= :from)
              AND (CAST(:to AS timestamp) IS NULL OR e.eventTime <= :to)
            GROUP BY e.sourceIp, e.destinationIp, e.protocol
            ORDER BY COUNT(e) DESC
            """)
    List<Object[]> writeCommsSummary(
            @Param("from") LocalDateTime from,
            @Param("to") LocalDateTime to
    );

    /**
     * Every distinct src↔dst pair ever observed in the DPI stream, with its
     * protocol and event count. Drives the Network Topology "observed
     * connections" edges - these are REAL links from the pcap dissector, not
     * anomaly-derived ones.
     *
     * Returns rows of [sourceIp, destinationIp, protocol, count].
     */
    @Query("""
            SELECT e.sourceIp, e.destinationIp, e.protocol, COUNT(e), MIN(e.eventTime), MAX(e.eventTime)
            FROM DpiEvent e
            WHERE e.sourceIp IS NOT NULL AND e.destinationIp IS NOT NULL
              AND (CAST(:from AS timestamp) IS NULL OR e.eventTime >= :from)
              AND (CAST(:to AS timestamp) IS NULL OR e.eventTime <= :to)
            GROUP BY e.sourceIp, e.destinationIp, e.protocol
            ORDER BY COUNT(e) DESC
            """)
    List<Object[]> observedConnections(
            @Param("from") LocalDateTime from,
            @Param("to") LocalDateTime to,
            Pageable pageable
    );

    /**
     * Global per-(protocol, functionCode) histogram <b>excluding</b> the given
     * pcap session. Used by the anomaly rule engine's "rare function code"
     * rule - we want to ask "is this fc rare against everything we've ever
     * seen <i>before</i> this upload?", which means excluding the just-saved
     * batch from the count.
     *
     * <p>Returns rows of [protocol, functionCode, count].
     */
    @Query("""
            SELECT e.protocol, e.functionCode, COUNT(e)
            FROM DpiEvent e
            WHERE e.functionCode IS NOT NULL
              AND (CAST(:excludeSession AS string) IS NULL OR e.pcapSessionId <> :excludeSession)
            GROUP BY e.protocol, e.functionCode
            """)
    List<Object[]> globalFunctionCodeHistogramExcludingSession(
            @Param("excludeSession") String excludeSession
    );

    /**
     * Historical occurrence count of ONE {@code (protocol, functionCode)} pair,
     * excluding the given pcap session, <b>capped at {@code cap}</b>. The rare
     * function-code rule only needs to know whether the count is below a small
     * threshold, so this stops after {@code cap} rows on the
     * {@code idx_dpi_events_function (protocol, function_code)} index instead of
     * the full-table GROUP BY of {@link #globalFunctionCodeHistogramExcludingSession}
     * (a sequential scan of the whole multi-million-row table on every upload).
     * Session filter matches that query exactly ({@code pcap_session_id <> :s},
     * so rows with a NULL session id are not counted, as before).
     */
    @Query(value = """
            SELECT COUNT(*) FROM (
              SELECT 1 FROM dpi_events
              WHERE protocol = :protocol
                AND function_code = :functionCode
                AND pcap_session_id <> :excludeSession
              LIMIT :cap
            ) capped
            """, nativeQuery = true)
    long countFunctionCodeExcludingSessionCapped(
            @Param("protocol") String protocol,
            @Param("functionCode") String functionCode,
            @Param("excludeSession") String excludeSession,
            @Param("cap") int cap
    );

    /**
     * Passive asset discovery: per (device-ip, protocol) aggregates, one view
     * treating the IP as the destination (responder/slave) and one as the source
     * (initiator/master). Rows: [ip, protocol, count, firstSeen, lastSeen].
     */
    @Query("""
            SELECT e.destinationIp, e.protocol, COUNT(e), MIN(e.eventTime), MAX(e.eventTime)
            FROM DpiEvent e WHERE e.destinationIp IS NOT NULL
            GROUP BY e.destinationIp, e.protocol
            """)
    List<Object[]> deviceStatsAsDestination();

    @Query("""
            SELECT e.sourceIp, e.protocol, COUNT(e), MIN(e.eventTime), MAX(e.eventTime)
            FROM DpiEvent e WHERE e.sourceIp IS NOT NULL
            GROUP BY e.sourceIp, e.protocol
            """)
    List<Object[]> deviceStatsAsSource();

    /** Observed (register address, value) pairs for a device - seeds the twin's behavioral clone. */
    @Query("""
            SELECT e.registerAddress, e.value FROM DpiEvent e
            WHERE (e.sourceIp = :ip OR e.destinationIp = :ip) AND e.registerAddress IS NOT NULL AND e.value IS NOT NULL
            """)
    List<Object[]> registerProfile(@Param("ip") String ip, org.springframework.data.domain.Pageable pageable);

    /**
     * Distinct protocols present in the whole DPI stream, with event counts,
     * busiest first. Feeds the "Decoded packets" protocol chips so every
     * ingested protocol is selectable - not only those in the last page of
     * rows. Rows: [protocol, count].
     */
    @Query("""
            SELECT e.protocol, COUNT(e) FROM DpiEvent e
            WHERE e.protocol IS NOT NULL
            GROUP BY e.protocol
            ORDER BY COUNT(e) DESC
            """)
    List<Object[]> protocolCounts();

    // --- Session cleanup ---------------------------------------------------

    long countByPcapSessionId(String pcapSessionId);

    /** "Is there any DPI telemetry at all?" - a LIMIT 1 probe, not a COUNT(*). */
    boolean existsByIdIsNotNull();
    void deleteByPcapSessionId(String pcapSessionId);

    /** All DPI events persisted for one upload - used to run the anomaly rule
     *  engine once over the whole session after windowed ingestion. */
    List<DpiEvent> findByPcapSessionId(String pcapSessionId);
}
