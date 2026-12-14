package com.safetech.otshield.service;

import com.safetech.otshield.model.IngestionEvent;
import com.safetech.otshield.repository.IngestionEventRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Tracks live-ingestion activity so the UI can show WHO is feeding the platform
 * and HOW MUCH, without fabricating anything: every data point here is a real
 * {@code POST /api/upload/pcap} that actually hit the analysis pipeline. A SPAN
 * sensor (see {@code sensor/span_sensor.py}) uploads rolling pcaps and tags each
 * with an {@code X-Sensor-Id} header; manual browser uploads show up as the
 * {@code manual-upload} sensor.
 *
 * Durable: each upload is persisted to {@code ingestion_events} (one row), so the
 * feed and its counters survive restarts and stay in step with the durable
 * {@code dpi_events} that back the Decoded-packets window totals. (It used to be
 * in-memory only, which reset on every restart and diverged from the DB.)
 */
@Service
public class IngestionMonitorService {

    private static final Logger log = LoggerFactory.getLogger(IngestionMonitorService.class);

    /** How many recent ingest events to consider for the feed when no time window is set. */
    public static final int MAX_EVENTS = 500;
    /** A sensor is "online" if it uploaded within this window. */
    private static final long ONLINE_WINDOW_MS = 180_000L; // 3 min

    /** One recorded upload, with what the pipeline found in it. */
    public record IngestEvent(long ts, String sensorId, String host, String iface,
                              String remoteIp, String filename, long bytes,
                              int packets, boolean parsed, int newAssets, int newAnomalies,
                              List<String> protocols) {}

    private final IngestionEventRepository repository;

    public IngestionMonitorService(IngestionEventRepository repository) {
        this.repository = repository;
    }

    private static String nz(String s) { return (s == null || s.isBlank()) ? "" : s.trim(); }

    /** Record one upload plus the pipeline findings. Called from the pcap upload path. */
    public void track(String sensorId, String host, String iface, String remoteIp,
                      String filename, long bytes, int packets, boolean parsed,
                      int newAssets, int newAnomalies, List<String> protocols) {
        String sid = nz(sensorId);
        if (sid.isEmpty()) sid = "manual-upload";
        List<String> protos = (protocols == null) ? List.of()
                : protocols.stream().filter(p -> p != null && !p.isBlank())
                        .map(String::trim).distinct().collect(Collectors.toList());

        IngestionEvent e = new IngestionEvent();
        e.setId(UUID.randomUUID().toString());
        e.setTs(System.currentTimeMillis());
        e.setSensorId(sid);
        e.setHost(nz(host));
        e.setIface(nz(iface));
        e.setRemoteIp(nz(remoteIp));
        e.setFilename(nz(filename));
        e.setBytes(Math.max(0, bytes));
        e.setPackets(Math.max(0, packets));
        e.setParsed(parsed);
        e.setNewAssets(Math.max(0, newAssets));
        e.setNewAnomalies(Math.max(0, newAnomalies));
        e.setProtocolsCsv(String.join(",", protos));
        try {
            repository.save(e);
        } catch (Exception ex) {
            // Never let feed persistence break the upload pipeline.
            log.warn("Failed to persist ingestion event for {}: {}", e.getFilename(), ex.toString());
        }
    }

    /**
     * Load the base event list, newest-first, as records for aggregation.
     * A positive {@code sinceMs} returns every event in that window; otherwise the
     * most recent {@link #MAX_EVENTS} (keeps the "all" view bounded as before).
     */
    private List<IngestEvent> load(long sinceMs) {
        List<IngestionEvent> rows = sinceMs > 0
                ? repository.findByTsGreaterThanEqualOrderByTsDesc(sinceMs)
                : repository.findByOrderByTsDesc(PageRequest.of(0, MAX_EVENTS));
        List<IngestEvent> out = new ArrayList<>(rows.size());
        for (IngestionEvent e : rows) out.add(toRecord(e));
        return out;
    }

    private IngestEvent toRecord(IngestionEvent e) {
        String csv = e.getProtocolsCsv();
        List<String> protos = (csv == null || csv.isBlank()) ? List.of()
                : Arrays.stream(csv.split(",")).map(String::trim).filter(s -> !s.isBlank())
                        .collect(Collectors.toList());
        return new IngestEvent(e.getTs(), e.getSensorId(), nz(e.getHost()), nz(e.getIface()),
                nz(e.getRemoteIp()), nz(e.getFilename()), e.getBytes(), e.getPackets(), e.isParsed(),
                e.getNewAssets(), e.getNewAnomalies(), protos);
    }

    /** The recent ingest feed, newest first. */
    public List<Map<String, Object>> recent(int limit) {
        return recent(limit, 0L);
    }

    /**
     * The recent ingest feed, newest first, limited to events at or after
     * {@code sinceMs} (epoch millis; {@code <= 0} means no time bound).
     */
    public List<Map<String, Object>> recent(int limit, long sinceMs) {
        int cap = Math.max(1, Math.min(limit, MAX_EVENTS));
        List<Map<String, Object>> out = new ArrayList<>();
        for (IngestEvent e : load(sinceMs)) {
            out.add(eventMap(e));
            if (out.size() >= cap) break;
        }
        return out;
    }

    /** Per-sensor status + aggregate counters, over the retained window. */
    public Map<String, Object> summary() {
        return summary(0L);
    }

    /**
     * Per-sensor status + aggregate counters over the selected time window.
     * {@code sinceMs} (epoch millis; {@code <= 0} means the full retained window)
     * drops captures older than the cutoff so the "last 15m / 1h / 24h" views
     * reflect only recent activity. Totals stay cumulative WITHIN the window.
     */
    public Map<String, Object> summary(long sinceMs) {
        long now = System.currentTimeMillis();
        List<IngestEvent> events = load(sinceMs);
        // events are newest-first, so each group's list stays newest-first.
        Map<String, List<IngestEvent>> bySensor = events.stream()
                .collect(Collectors.groupingBy(IngestEvent::sensorId, LinkedHashMap::new, Collectors.toList()));

        List<Map<String, Object>> sensors = new ArrayList<>();
        long aggPacketsPerMin = 0;
        long aggBytes = 0;
        long aggPackets = 0;
        long aggAssets = 0;
        long aggAnomalies = 0;
        Set<String> allProtocols = new TreeSet<>();
        int online = 0;

        for (Map.Entry<String, List<IngestEvent>> en : bySensor.entrySet()) {
            List<IngestEvent> evs = en.getValue();
            IngestEvent last = evs.get(0);
            boolean isOnline = (now - last.ts()) <= ONLINE_WINDOW_MS;
            if (isOnline) online++;

            long packetsLastMin = 0, packets5m = 0, bytes = 0, packets = 0;
            long sAssets = 0, sAnomalies = 0;
            Set<String> sProtocols = new TreeSet<>();
            for (IngestEvent e : evs) {
                bytes += e.bytes();
                packets += e.packets();
                sAssets += e.newAssets();
                sAnomalies += e.newAnomalies();
                if (e.protocols() != null) sProtocols.addAll(e.protocols());
                if (now - e.ts() <= 60_000L) packetsLastMin += e.packets();
                if (now - e.ts() <= 300_000L) packets5m += e.packets();
            }
            aggPacketsPerMin += packetsLastMin;
            aggBytes += bytes;
            aggPackets += packets;
            aggAssets += sAssets;
            aggAnomalies += sAnomalies;
            allProtocols.addAll(sProtocols);

            Map<String, Object> s = new LinkedHashMap<>();
            s.put("sensorId", en.getKey());
            s.put("host", last.host());
            s.put("iface", last.iface());
            s.put("remoteIp", last.remoteIp());
            s.put("online", isOnline);
            s.put("lastSeen", last.ts());
            s.put("uploads", evs.size());
            s.put("packets", packets);
            s.put("bytes", bytes);
            s.put("packetsLastMin", packetsLastMin);
            s.put("packets5m", packets5m);
            s.put("lastFilename", last.filename());
            s.put("lastPackets", last.packets());
            s.put("lastParsed", last.parsed());
            s.put("newAssets", sAssets);
            s.put("newAnomalies", sAnomalies);
            s.put("protocols", new ArrayList<>(sProtocols));
            sensors.add(s);
        }
        // Online sensors first, then most-recently-seen.
        sensors.sort((a, b) -> {
            int byOnline = Boolean.compare((Boolean) b.get("online"), (Boolean) a.get("online"));
            if (byOnline != 0) return byOnline;
            return Long.compare((Long) b.get("lastSeen"), (Long) a.get("lastSeen"));
        });

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sensors", sensors);
        out.put("totalSensors", bySensor.size());
        out.put("onlineSensors", online);
        out.put("packetsPerMin", aggPacketsPerMin);
        out.put("windowPackets", aggPackets);
        out.put("windowBytes", aggBytes);
        out.put("windowAssets", aggAssets);
        out.put("windowAnomalies", aggAnomalies);
        out.put("protocols", new ArrayList<>(allProtocols));
        out.put("windowEvents", events.size());
        out.put("retainedMax", MAX_EVENTS);
        return out;
    }

    private Map<String, Object> eventMap(IngestEvent e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ts", e.ts());
        m.put("sensorId", e.sensorId());
        m.put("host", e.host());
        m.put("iface", e.iface());
        m.put("remoteIp", e.remoteIp());
        m.put("filename", e.filename());
        m.put("bytes", e.bytes());
        m.put("packets", e.packets());
        m.put("parsed", e.parsed());
        m.put("newAssets", e.newAssets());
        m.put("newAnomalies", e.newAnomalies());
        m.put("protocols", e.protocols());
        return m;
    }
}
