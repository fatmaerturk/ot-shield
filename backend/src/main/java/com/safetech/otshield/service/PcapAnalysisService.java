package com.safetech.otshield.service;

import com.safetech.otshield.model.PacketInfo;
import com.safetech.otshield.model.Asset;
import com.safetech.otshield.model.DpiEvent;
import com.safetech.otshield.dto.AssetDTO;
import com.safetech.otshield.repository.DpiEventRepository;
import com.safetech.otshield.service.dpi.ModbusDissector;
import com.safetech.otshield.service.dpi.S7CommDissector;
import com.safetech.otshield.service.dpi.IEC104Dissector;
import com.safetech.otshield.service.dpi.Dnp3Dissector;
import com.safetech.otshield.service.dpi.EtherNetIpDissector;
import com.safetech.otshield.service.dpi.MqttDissector;
import com.safetech.otshield.service.dpi.OpcUaDissector;
import com.safetech.otshield.service.dpi.BacnetDissector;
import com.safetech.otshield.service.dpi.GooseDissector;
import com.safetech.otshield.service.dpi.MmsDissector;
import com.safetech.otshield.service.dpi.rules.DpiAnomalyRuleEngine;
import com.safetech.otshield.websocket.LivePacketHandler;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import org.pcap4j.packet.namednumber.IpNumber;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import jakarta.annotation.PostConstruct;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

import org.pcap4j.packet.EthernetPacket;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.HashMap;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import org.pcap4j.core.PacketListener;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.stream.Collectors;
import java.util.Set;
import java.util.HashSet;

@Service
public class PcapAnalysisService {

    private static final Logger logger = LoggerFactory.getLogger(PcapAnalysisService.class);
    private LivePacketHandler packetHandler;
    private final ObjectMapper objectMapper = new ObjectMapper();
    private Map<String, String> ouiMap = new HashMap<>();

    private PcapHandle liveHandle;
    private ExecutorService captureExecutor;
    private final AtomicBoolean capturing = new AtomicBoolean(false);

    // Asset detection tracking
    private final Set<String> detectedIpAddresses = new HashSet<>();
    private final Set<String> detectedMacAddresses = new HashSet<>();
    private final Set<String> detectedHostnames = new HashSet<>();
    // Per-run map of device IP -> the ICS protocol it speaks (not the transport).
    private final Map<String, String> runIpProtocol = new HashMap<>();
    // Per-run map of device IP -> [vendor, model] read from a device-identification
    // exchange (e.g. MODBUS FC43), so the asset gets the real identity regardless
    // of which packet first triggered its discovery.
    private final Map<String, String[]> runIpDeviceId = new HashMap<>();
    // Per-run map of device IP -> the Ethernet source MAC seen for it, and the
    // set of router/gateway MACs (one MAC forwarding for many IPs). The OUI of a
    // router MAC must NOT be attributed as the vendor of the hosts behind it.
    private final Map<String, String> runIpToMac = new HashMap<>();
    private final Set<String> runRouterMacs = new HashSet<>();
    // Per-run map of a behind-the-gateway IP -> the OUI vendor of the router/switch
    // MAC that carries its traffic (e.g. "Cisco Systems, Inc"). Recorded as an
    // "uplink/gateway" hint, NOT as the host's own vendor (which stays Unknown).
    private final Map<String, String> runIpGatewayVendor = new HashMap<>();
    // Per-run map of MAC -> its preferred (routable, non-link-local) IP, so an
    // fe80:: link-local address is folded into the same device's primary IP
    // instead of becoming a duplicate asset.
    private final Map<String, String> runMacPrimaryIp = new HashMap<>();
    // Per-run map of device IP -> inferred Purdue level (0..5) from the ICS
    // protocol + service port + role (server/responder = controller/outstation at
    // the lower level; client/initiator = supervisory one level up). This rescues
    // OT hosts that speak an industrial protocol on a non-standard port (or were
    // first seen on a TCP handshake) from defaulting to LEVEL_3 (Enterprise).
    private final Map<String, Integer> runIpIcsLevel = new HashMap<>();
    // Per-run set of device IPs detected as industrial-DMZ boundary hosts: a host
    // that exchanges traffic with BOTH the OT side and the IT/enterprise side
    // across a subnet boundary (historian, OPC tunnel, jump host, patch server).
    private final Set<String> runDmzBridgeIps = new HashSet<>();
    // Location hint stamped on a detected DMZ host so the topology groups it in
    // the Industrial DMZ zone (the frontend reads a DMZ/perimeter keyword from
    // the asset location). Marked "inferred" so it is never mistaken for an
    // operator-entered location.
    private static final String DMZ_LOCATION_HINT = "Industrial DMZ (inferred - OT/IT bridge)";
    // A MAC that is the source for more than this many distinct IPs is treated as
    // a forwarding router/switch, not a single host.
    private static final int ROUTER_MAC_IP_THRESHOLD = 4;

    // Protocol-to-manufacturer and model mappings for deep packet inspection
    private static final Map<String, String> PROTOCOL_MANUFACTURER_MAP = new HashMap<>();
    private static final Map<String, String> PROTOCOL_MODEL_MAP = new HashMap<>();
    static {
        // Honest fallbacks only. A protocol does NOT reveal the vendor or a
        // specific model (a MODBUS device is not necessarily a Siemens S7-1200),
        // so we never fabricate one - the real vendor comes from the MAC OUI and
        // the real model from a device-identification exchange (MODBUS FC43,
        // CDP/LLDP, HTTP banner) when the capture contains it. These maps only
        // provide a generic, truthful protocol label when nothing better exists.
        String UNKNOWN = "Unknown";
        for (String p : new String[]{"MODBUS", "DNP3", "OPC UA", "HTTP", "HTTPS", "ICMP",
                "TCP", "UDP", "IEC104", "SNMP", "BACNET", "PROFINET", "ETHERNET/IP", "S7COMM"}) {
            PROTOCOL_MANUFACTURER_MAP.put(p, UNKNOWN);
        }
        PROTOCOL_MODEL_MAP.put("MODBUS", "MODBUS device");
        PROTOCOL_MODEL_MAP.put("S7COMM", "S7 device");
        PROTOCOL_MODEL_MAP.put("DNP3", "DNP3 device");
        PROTOCOL_MODEL_MAP.put("OPC UA", "OPC UA device");
        PROTOCOL_MODEL_MAP.put("HTTP", "HTTP service");
        PROTOCOL_MODEL_MAP.put("HTTPS", "TLS service");
        PROTOCOL_MODEL_MAP.put("ICMP", "IP host");
        PROTOCOL_MODEL_MAP.put("TCP", "Generic Device");
        PROTOCOL_MODEL_MAP.put("UDP", "Generic Device");
        PROTOCOL_MODEL_MAP.put("IEC104", "IEC 60870-5-104 device");
        PROTOCOL_MODEL_MAP.put("SNMP", "SNMP device");
        PROTOCOL_MODEL_MAP.put("BACNET", "BACnet device");
        PROTOCOL_MODEL_MAP.put("PROFINET", "PROFINET device");
        PROTOCOL_MODEL_MAP.put("ETHERNET/IP", "EtherNet/IP device");
    }

    // CIP Vendor ID to Name mapping (example)
    private static final Map<Integer,String> CIP_VENDOR_MAP = new HashMap<>();
    static {
        CIP_VENDOR_MAP.put(1, "Rockwell Automation");
        CIP_VENDOR_MAP.put(2, "ODVA");
        CIP_VENDOR_MAP.put(10, "Siemens");
        CIP_VENDOR_MAP.put(11, "Schneider Electric");
        CIP_VENDOR_MAP.put(12, "Honeywell");
        CIP_VENDOR_MAP.put(13, "ABB");
        CIP_VENDOR_MAP.put(14, "Emerson");
        CIP_VENDOR_MAP.put(15, "Yokogawa");
        CIP_VENDOR_MAP.put(16, "Mitsubishi");
        CIP_VENDOR_MAP.put(17, "Omron");
        CIP_VENDOR_MAP.put(18, "Phoenix Contact");
        CIP_VENDOR_MAP.put(19, "Beckhoff");
        CIP_VENDOR_MAP.put(20, "B&R Automation");
    }

    // Map to store LLDP-discovered system descriptions (model info)
    private final ConcurrentMap<String, String> lldpModelMap = new ConcurrentHashMap<>();

    // Add CDP model map field
    private final ConcurrentMap<String, String> cdpModelMap = new ConcurrentHashMap<>();

    @Autowired
    public void setLivePacketHandler(@Lazy LivePacketHandler packetHandler) {
        this.packetHandler = packetHandler;
    }

    @Autowired
    private AssetService assetService;

    @Autowired(required = false)
    private DpiEventRepository dpiEventRepository;

    /**
     * Optional DPI → Anomaly rule engine. Wired only when the rules package
     * beans are present so the core pcap pipeline keeps working in slimmer
     * test contexts.
     */
    @Autowired(required = false)
    private DpiAnomalyRuleEngine dpiAnomalyRuleEngine;

    /**
     * Optional. After an upload's DPI events are persisted we ask the connection
     * rollup to refresh so new topology edges / protocols appear promptly
     * (within seconds) instead of waiting for the next scheduled tick. The call
     * is non-blocking and best-effort.
     */
    @Autowired(required = false)
    private DpiSummaryService dpiSummaryService;

    /** Last pcap-session id produced by {@link #analyzePcapFile(String)}. */
    private volatile String lastPcapSessionId;

    /**
     * @return the pcap-session id of the most recent {@link #analyzePcapFile(String)}
     *     invocation, or {@code null} if none has completed. Used by the upload
     *     controller to correlate DPI events with a specific upload.
     */
    public String getLastPcapSessionId() {
        return lastPcapSessionId;
    }

    @PostConstruct
    public void loadOuiMap() {
        try {
            URL url = new URL("https://standards-oui.ieee.org/oui/oui.txt");
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(url.openStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.contains("(hex)")) {
                        String[] parts = line.split("\\s+\\(hex\\)\\s+");
                        if (parts.length == 2) {
                            String oui = parts[0].replace('-', ':').toUpperCase();
                            String vendor = parts[1].trim();
                            ouiMap.put(oui, vendor);
                        }
                    }
                }
            }
        } catch (Exception e) {
            logger.warn("Error loading IEEE OUI list: {}", e.getMessage());
        }
    }

    /**
     * Outcome of analysing one uploaded pcap. The whole capture is NEVER held in
     * memory at once: packets are processed in bounded windows (see
     * {@link #analyzePcapFile(String)}), so {@code sample} is only a capped preview
     * for the UI while {@code total} and {@code protocols} describe the full file
     * and every DPI event / asset has already been persisted.
     */
    public static final class PcapAnalysisResult {
        private final List<PacketInfo> sample;
        private final long total;
        private final List<String> protocols;
        private final String pcapSessionId;
        public PcapAnalysisResult(List<PacketInfo> sample, long total, List<String> protocols, String pcapSessionId) {
            this.sample = sample; this.total = total; this.protocols = protocols; this.pcapSessionId = pcapSessionId;
        }
        /** Bounded preview packets (first {@code SAMPLE_MAX}), for the upload response. */
        public List<PacketInfo> getSample() { return sample; }
        /** Total packets parsed from the whole file (may far exceed the sample). */
        public long getTotal() { return total; }
        /** Distinct protocols observed across the whole file (bounded set). */
        public List<String> getProtocols() { return protocols; }
        public String getPcapSessionId() { return pcapSessionId; }
    }

    /**
     * Analyse an uploaded pcap with <b>bounded memory, regardless of file size</b>.
     *
     * <p>The capture is read in windows of {@code WINDOW} packets. Each window is
     * dissected, its DPI events persisted and its assets detected, then discarded
     * before the next window is read - so a 10-packet file and a 10-million-packet
     * file use the same ~{@code WINDOW}-packet working set and neither can OOM the
     * backend (an earlier all-in-memory version was killed by a 1M-packet upload).
     *
     * <p>Only the first {@code SAMPLE_MAX} packets are retained, purely to preview
     * in the upload response; the returned {@link PcapAnalysisResult#getTotal()}
     * and {@code getProtocols()} always reflect the entire file.
     *
     * <p>Trade-off of windowing: asset/router-MAC heuristics in
     * {@link #detectAndSaveAssets(List)} run per window rather than over the whole
     * capture. Cross-window duplicate assets are still collapsed by the DB
     * existence check, so the inventory stays correct.
     */
    /**
     * Progress sink for a running analysis. Invoked with the session id up front
     * (count 0, done=false), then with the cumulative packet count after every
     * persisted window, and finally once with done=true. Lets the upload
     * endpoint return immediately and surface progress asynchronously.
     */
    @FunctionalInterface
    public interface ProgressListener {
        void onProgress(String pcapSessionId, long packetsProcessed, boolean done);
    }

    public PcapAnalysisResult analyzePcapFile(String filePath) {
        return analyzePcapFile(filePath, null);
    }

    public PcapAnalysisResult analyzePcapFile(String filePath, ProgressListener progress) {
        logger.info("Starting PCAP analysis for file: {}", filePath);
        // One session id per upload - lets us later delete/replay a specific
        // pcap's DPI events without touching the rest.
        final String pcapSessionId = UUID.randomUUID().toString();
        final int WINDOW = 50_000;      // packets processed (and freed) per window
        final int SAMPLE_MAX = 5_000;   // packets kept only for the UI preview

        final List<PacketInfo> sample = new ArrayList<>();
        final java.util.LinkedHashSet<String> protocols = new java.util.LinkedHashSet<>();
        final long[] total = {0L};

        // Publish the session id immediately so an async caller can link to the
        // DPI / topology views for this upload while it is still parsing.
        if (progress != null) {
            try { progress.onProgress(pcapSessionId, 0L, false); } catch (Exception ignore) { }
        }

        try {
            java.io.File file = new java.io.File(filePath);
            if (!file.exists()) {
                logger.error("PCAP file does not exist: {}", filePath);
                throw new RuntimeException("PCAP file does not exist: " + filePath);
            }
            if (!file.canRead()) {
                logger.error("PCAP file is not readable: {}", filePath);
                throw new RuntimeException("PCAP file is not readable: " + filePath);
            }
            logger.info("PCAP file exists and is readable, size: {} bytes", file.length());

            PcapHandle handle;
            try {
                handle = Pcaps.openOffline(filePath);
            } catch (UnsatisfiedLinkError e) {
                // Do NOT fabricate packets - returning simulated traffic as if it
                // were the analyst's real capture is misleading. Surface the
                // missing dependency instead and return an empty result.
                logger.error("PCAP native library (libpcap/Npcap) not available - cannot parse '{}'. "
                    + "Install libpcap (Linux) or Npcap (Windows) to enable PCAP analysis. "
                    + "Returning no packets rather than simulated data.", filePath, e);
                return new PcapAnalysisResult(sample, 0L, java.util.List.of(), pcapSessionId);
            }

            // One reusable window buffer. readInWindow counts packets DISPATCHED
            // (incl. ones dropped as unsupported) so we can tell a full window from
            // end-of-file independently of how many converted.
            final List<PacketInfo> window = new ArrayList<>();
            final int[] readInWindow = {0};
            final PcapHandle h = handle;
            PacketListener listener = packet -> {
                readInWindow[0]++;
                try {
                    PacketInfo info = convertPacketToInfo(packet, h.getTimestamp());
                    if (info != null) {
                        window.add(info);
                        if (sample.size() < SAMPLE_MAX) sample.add(info);
                        String pr = info.getProtocol();
                        if (pr != null && !pr.trim().isEmpty() && protocols.size() < 64) protocols.add(pr.trim());
                    }
                } catch (Exception e) {
                    logger.warn("Error parsing packet: {}", e.getMessage());
                }
            };

            // Cross-packet asset dedup is per UPLOAD, not per window - reset once here.
            clearDetectedAssetsTracking();
            // Phase timers so the logs show where a slow parse actually spends its
            // time (decode is CPU-bound pcap4j dissection; persist is the batched
            // DB writes; assets is discovery + its DB checks). Nanos, logged once.
            long decodeNanos = 0, persistNanos = 0, assetNanos = 0;
            try {
                while (true) {
                    readInWindow[0] = 0;
                    window.clear();
                    long d0 = System.nanoTime();
                    handle.loop(WINDOW, listener);   // up to WINDOW packets, or until EOF
                    decodeNanos += System.nanoTime() - d0;
                    if (!window.isEmpty()) {
                        total[0] += window.size();
                        // Persist this window's DPI events, then detect its assets.
                        long p0 = System.nanoTime();
                        persistDpiEvents(window, pcapSessionId);
                        persistNanos += System.nanoTime() - p0;
                        try {
                            long a0 = System.nanoTime();
                            detectAndSaveAssets(window);
                            assetNanos += System.nanoTime() - a0;
                        } catch (Exception e) {
                            logger.warn("Asset detection failed for a window of {}: {}", filePath, e.getMessage());
                        }
                        if (progress != null) {
                            try { progress.onProgress(pcapSessionId, total[0], false); } catch (Exception ignore) { }
                        }
                    }
                    if (readInWindow[0] < WINDOW) break;   // short read => end of file
                }
                logger.info("PCAP parse breakdown for {}: decode={}ms persist={}ms assets={}ms over {} packets",
                        filePath, decodeNanos / 1_000_000, persistNanos / 1_000_000,
                        assetNanos / 1_000_000, total[0]);
            } catch (PcapNativeException | NotOpenException e) {
                logger.error("Error during PCAP parsing: {}", e.getMessage(), e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                logger.warn("PCAP loop interrupted: {}", e.getMessage());
            } catch (Exception e) {
                logger.error("Unexpected error during PCAP parsing: {}", e.getMessage(), e);
            } finally {
                try { handle.close(); } catch (Exception ignore) { /* closing best-effort */ }
            }
        } catch (Exception e) {
            logger.error("Error during file validation: {}", e.getMessage(), e);
        }

        if (total[0] == 0) {
            logger.info("No supported packets parsed from file {} (unsupported link type, empty, or fully filtered capture).", filePath);
        }
        logger.info("Parsed {} packets ({} kept for preview) from file {}", total[0], sample.size(), filePath);

        // All windows are persisted - now evaluate anomaly rules once over the
        // whole session (instead of per window, which starved the DB pool).
        long ruleStart = System.nanoTime();
        runRuleEngineForSession(pcapSessionId);
        logger.info("PCAP rule engine for session {}: {}ms", pcapSessionId,
                (System.nanoTime() - ruleStart) / 1_000_000);

        // Refresh the connection rollup so this upload's new edges/protocols show
        // up on Topology within seconds, not at the next 60s scheduled tick.
        // Non-blocking (runs on the rollup's own worker); never fails the upload.
        if (dpiSummaryService != null) {
            try { dpiSummaryService.requestRefresh(); } catch (Exception ignore) { /* best-effort */ }
        }

        this.lastPcapSessionId = pcapSessionId;
        if (progress != null) {
            try { progress.onProgress(pcapSessionId, total[0], true); } catch (Exception ignore) { }
        }
        return new PcapAnalysisResult(sample, total[0], new ArrayList<>(protocols), pcapSessionId);
    }

    /**
     * Convert every {@link PacketInfo} with a populated {@code dpiFields} map
     * into a {@link DpiEvent} and batch-save. One session id per upload is
     * recorded on every row so a future re-analysis can delete the old batch
     * via {@link DpiEventRepository#deleteByPcapSessionId(String)}.
     *
     * <p>Persistence is best-effort: a failure here must never fail the upload
     * itself, so any exception is logged and swallowed.
     */
    private void persistDpiEvents(List<PacketInfo> packets, String pcapSessionId) {
        if (dpiEventRepository == null || packets == null || packets.isEmpty()) {
            return;
        }
        List<DpiEvent> events = new ArrayList<>();
        for (PacketInfo info : packets) {
            DpiEvent e = buildDpiEvent(info, pcapSessionId);
            if (e != null) events.add(e);
        }
        if (events.isEmpty()) {
            logger.debug("No DPI-eligible packets in pcap session {}", pcapSessionId);
            return;
        }
        try {
            // Save in sub-batches instead of one giant saveAll so Hibernate never
            // builds a single insert batch of hundreds of thousands of rows (which
            // spikes heap and WAL). This runs once per window during streaming.
            final int SAVE_BATCH = 2_000;
            for (int i = 0; i < events.size(); i += SAVE_BATCH) {
                dpiEventRepository.saveAll(events.subList(i, Math.min(i + SAVE_BATCH, events.size())));
            }
            logger.info("Persisted {} DPI events for pcap session {}", events.size(), pcapSessionId);
        } catch (Exception ex) {
            logger.warn("Failed to persist DPI events for session {}: {}", pcapSessionId, ex.getMessage());
        }
        // NOTE: the anomaly rule engine is intentionally NOT fired here. With
        // windowed ingestion this helper runs once per window, and the engine's
        // "baseline over the whole table" query is far too heavy to repeat ~N
        // times per upload (it starved the connection pool and silently dropped
        // later windows). It is now run exactly once, over the whole session,
        // from runRuleEngineForSession(..) after all windows are persisted.
    }

    /**
     * Run the DPI anomaly rule engine ONCE for a completed upload, over every
     * event persisted under {@code pcapSessionId}. Called after all windows are
     * saved so the engine sees the full session in a single pass (matching the
     * old single-shot semantics) without re-scanning per window. Best-effort:
     * any failure is logged, never propagated to the upload caller.
     */
    private void runRuleEngineForSession(String pcapSessionId) {
        if (dpiAnomalyRuleEngine == null || dpiEventRepository == null) return;
        try {
            List<DpiEvent> sessionEvents = dpiEventRepository.findByPcapSessionId(pcapSessionId);
            if (sessionEvents.isEmpty()) return;
            // Guard: an unusually large bulk import would pull millions of rows
            // into memory just for rule evaluation. DPI/topology data is already
            // fully persisted; skip only the anomaly pass in that extreme case.
            final int RULE_ENGINE_MAX = 300_000;
            if (sessionEvents.size() > RULE_ENGINE_MAX) {
                logger.warn("Skipping DPI rule engine for session {} - {} events exceed the {}-event in-memory "
                    + "limit; split the capture to run anomaly rules on it.",
                    pcapSessionId, sessionEvents.size(), RULE_ENGINE_MAX);
                return;
            }
            int emitted = dpiAnomalyRuleEngine.evaluateAndPersist(sessionEvents, pcapSessionId);
            if (emitted > 0) {
                logger.info("DPI rule engine emitted {} anomaly(ies) for pcap session {}", emitted, pcapSessionId);
            }
        } catch (Exception ex) {
            logger.warn("DPI rule engine failed for session {}: {}", pcapSessionId, ex.getMessage());
        }
    }

    /**
     * Project a {@link PacketInfo} onto a persistable {@link DpiEvent}, or
     * return {@code null} when the packet has nothing DPI-worthy (no dpiFields
     * populated - i.e. generic TCP/UDP traffic).
     */
    private DpiEvent buildDpiEvent(PacketInfo info, String pcapSessionId) {
        if (info == null) return null;
        Map<String, String> fields = info.getDpiFields();
        if (fields == null || fields.isEmpty()) return null;

        String functionCode = fields.get("function_code");
        String functionName = fields.get("function_name");
        String pduKind = fields.get("pdu_kind");
        // Only persist rows that at least tell us *what* happened - drops
        // COTP-only handshakes (which still set dpi fields but no fc).
        if (functionCode == null && functionName == null && pduKind == null) {
            return null;
        }

        String dpiJson = null;
        try {
            dpiJson = objectMapper.writeValueAsString(fields);
        } catch (Exception ex) {
            logger.debug("Could not serialise dpiFields to JSON: {}", ex.getMessage());
        }

        return DpiEvent.builder()
                .eventTime(info.getTimestamp() != null ? info.getTimestamp() : LocalDateTime.now())
                .sourceIp(info.getSourceIp())
                .destinationIp(info.getDestinationIp())
                .sourcePort(info.getSourcePort())
                .destinationPort(info.getDestinationPort())
                .protocol(info.getProtocol() != null ? info.getProtocol() : "UNKNOWN")
                .functionCode(functionCode)
                .functionName(functionName)
                .pduKind(pduKind)
                .isWrite(parseBool(fields.get("is_write")))
                .isException(parseBool(fields.get("is_exception")))
                .registerAddress(firstNonNull(fields.get("register_address"), fields.get("address")))
                .area(fields.get("area"))
                .value(firstNonNull(fields.get("value"), fields.get("value_hex")))
                .summary(truncate(info.getPayloadInfo(), 512))
                .dpiFieldsJson(dpiJson)
                .pcapSessionId(pcapSessionId)
                .build();
    }

    private static Boolean parseBool(String s) {
        if (s == null) return null;
        return "true".equalsIgnoreCase(s);
    }

    private static String firstNonNull(String a, String b) {
        return a != null ? a : b;
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }

    /** Purdue model level for a well-known ICS service port, or -1 if not ICS. */
    private static int purdueLevelForPort(int port) {
        switch (port) {
            // L1 - field controllers / PLCs / RTUs (the device that LISTENS on the
            // well-known industrial service port is the responder/outstation).
            case 502:    // Modbus TCP
            case 102:    // S7comm (ISO-TSAP) / IEC 61850 MMS
            case 20000:  // DNP3
            case 44818:  // EtherNet/IP explicit messaging
            case 2222:   // EtherNet/IP implicit I/O
            case 2404:   // IEC 60870-5-104
            case 34962:  // PROFINET RT
            case 34964:  // PROFINET context manager
            case 9600:   // OMRON FINS
            case 1962:   // PCWorx (Phoenix Contact)
            case 20547:  // ProConOS / MULTIPROG
            case 18245:  // GE SRTP
            case 18246:  // GE SRTP (alt)
            case 5094:   // HART-IP field gateway
            case 789:    // Red Lion Crimson
            case 1911:   // Niagara Fox (Tridium BMS controller)
            case 4911:   // Niagara Fox over TLS
                return 1; // control
            case 4840:   // OPC UA
            case 49320:  // KEPServerEX OPC UA
            case 47808:  // BACnet/IP
                return 2; // supervisory
            default:
                return -1; // not a recognized ICS service port
        }
    }

    /**
     * Base Purdue level for a device that SPEAKS the given ICS protocol as the
     * server/responder, when the service port is unknown (odd port, or the flow
     * was only seen from the client side). Returns -1 for non-ICS / unknown.
     *
     * <p>This is the protocol half of protocol+port+role classification: the
     * responder running an industrial protocol is a controller/outstation at the
     * returned level; its initiator peer sits one level up (handled by callers).
     */
    private static int levelFromIcsProtocol(String proto) {
        if (proto == null) return -1;
        switch (proto.toUpperCase()) {
            case "MODBUS":
            case "S7": case "S7COMM":
            case "ENIP": case "ETHERNET_IP": case "ETHERNETIP": case "ETHERNET/IP": case "CIP":
            case "PROFINET":
            case "DNP3":
            case "IEC104": case "IEC-104": case "IEC 104":
            case "BACNET":
                return 1; // PLC / RTU / field controller (responder)
            case "MMS":
            case "OPC_UA": case "OPCUA": case "OPC UA":
                return 2; // station bus / supervisory aggregation server
            default:
                return -1;
        }
    }

    /** Clamp an integer Purdue level (0..5) onto the enum. */
    private static Asset.PurdueLevel levelEnum(int lvl) {
        switch (lvl) {
            case 0:  return Asset.PurdueLevel.LEVEL_0;
            case 1:  return Asset.PurdueLevel.LEVEL_1;
            case 2:  return Asset.PurdueLevel.LEVEL_2;
            case 3:  return Asset.PurdueLevel.LEVEL_3;
            case 4:  return Asset.PurdueLevel.LEVEL_4;
            default: return Asset.PurdueLevel.LEVEL_5;
        }
    }

    /** Record the most control-authoritative (lowest) Purdue level seen for an IP. */
    private void recordIcsLevel(String ip, int lvl) {
        if (ip == null || ip.isEmpty() || lvl < 0) return;
        runIpIcsLevel.merge(ip, lvl, Math::min);
    }

    /** True for a plausible unicast IPv4 host (not loopback, link-local, multicast or broadcast). */
    private static boolean looksLikeRoutableHost(String ip) {
        if (ip == null) return false;
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return false; // not dotted-quad IPv4 (IPv6/hostname)
        try {
            int a = Integer.parseInt(parts[0]);
            int b = Integer.parseInt(parts[1]);
            int d = Integer.parseInt(parts[3]);
            if (a <= 0 || a >= 224) return false;   // 0.x, multicast, reserved/broadcast
            if (a == 127) return false;             // loopback
            if (a == 169 && b == 254) return false; // link-local
            if (d == 0 || d == 255) return false;   // network / broadcast address
            return true;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /** True when two IPv4 addresses share a /24 (first three octets). Non-IPv4
     *  inputs return true so they are skipped by cross-subnet bridge detection. */
    private static boolean sameSubnet24(String a, String b) {
        int ia = a.lastIndexOf('.'), ib = b.lastIndexOf('.');
        if (ia < 0 || ib < 0) return true;
        return a.substring(0, ia).equals(b.substring(0, ib));
    }

    private static String purdueLabel(int lvl) {
        switch (lvl) {
            case 0:  return "L0 (Process)";
            case 1:  return "L1 (Control)";
            case 2:  return "L2 (Supervisory)";
            case 3:  return "L3 (Operations)";
            default: return "L4/5 (Enterprise)";
        }
    }

    /**
     * Starts capturing packets live from the specified network interface.
     * @param interfaceName The name of the network interface (e.g., "eth0", "en0").
     * @throws PcapNativeException If there's an issue accessing libpcap/Npcap.
     * @throws NotOpenException If the handle is not open when expected.
     * @throws IllegalArgumentException If the interface name is not found.
     */
    public void startLiveCapture(String interfaceName) throws PcapNativeException, NotOpenException, IllegalArgumentException {
        if (capturing.compareAndSet(false, true)) {
            logger.info("Attempting to start live capture on interface: {}", interfaceName);

            try {
                PcapNetworkInterface nif = Pcaps.getDevByName(interfaceName);
                if (nif == null) {
                    capturing.set(false);
                    logger.error("Network interface not found: {}", interfaceName);
                    
                    // Get available interfaces for better error message
                    try {
                        List<PcapNetworkInterface> availableInterfaces = Pcaps.findAllDevs();
                        List<String> availableNames = availableInterfaces.stream()
                            .map(PcapNetworkInterface::getName)
                            .collect(java.util.stream.Collectors.toList());
                        
                        String errorMessage = String.format(
                            "Network interface '%s' not found. Available PCAP4J interfaces: %s", 
                            interfaceName, 
                            String.join(", ", availableNames)
                        );
                        logger.error(errorMessage);
                        throw new IllegalArgumentException(errorMessage);
                    } catch (Exception e2) {
                        logger.error("Could not retrieve available interfaces for error message: {}", e2.getMessage());
                        throw new IllegalArgumentException("Network interface not found: " + interfaceName + " (could not retrieve available interfaces)");
                    }
                }
                logger.info("Found interface: {} ({})", nif.getName(), nif.getDescription());

            int snapshotLength = 65536;
            int readTimeout = 1000; // Increased timeout for better stability
            liveHandle = nif.openLive(snapshotLength, PcapNetworkInterface.PromiscuousMode.NONPROMISCUOUS, readTimeout);
            
            // Note: Packet filtering removed due to PCAP4J version compatibility
            logger.info("Starting packet capture without filter on interface: {}", interfaceName);

            captureExecutor = Executors.newSingleThreadExecutor();
            captureExecutor.submit(() -> {
                logger.info("Packet capture thread started on {}", interfaceName);
                
                // Log interface statistics for debugging
                try {
                    logger.info("Interface statistics - Link type: {}, Description: {}", 
                        nif.getLinkLayerAddresses(), nif.getDescription());
                } catch (Exception e) {
                    logger.warn("Could not get interface statistics: {}", e.getMessage());
                }
                
                // Use native pcap_loop for more stable capturing
                PacketListener listener = packet -> {
                    try {
                        logger.debug("Received packet of length: {} bytes", packet.length());
                        PacketInfo packetInfo = convertPacketToInfo(packet, liveHandle.getTimestamp());
                        if (packetInfo != null) {
                            logger.debug("Broadcasting packet: {} -> {} ({})", 
                                packetInfo.getSourceIp(), packetInfo.getDestinationIp(), packetInfo.getProtocol());
                            
                            // Check if there are active WebSocket sessions before broadcasting
                            if (packetHandler != null && packetHandler.getSessionCount() > 0) {
                                try {
                                    packetHandler.broadcastPacketData(packetInfo);
                                } catch (Exception broadcastError) {
                                    logger.warn("Error broadcasting packet data: {}", broadcastError.getMessage());
                                }
                            } else {
                                logger.debug("No active WebSocket sessions, skipping packet broadcast");
                            }
                        }
                    } catch (Exception e) {
                        logger.warn("Error converting or broadcasting packet: {}", e.getMessage());
                        // Don't log full stack trace for every packet error to avoid log spam
                        if (logger.isDebugEnabled()) {
                            logger.debug("Full packet processing error:", e);
                        }
                    }
                };
                try {
                    logger.info("Starting pcap loop on interface: {}", interfaceName);
                    liveHandle.loop(-1, listener); // Blocks until breakLoop() called
                    logger.info("Pcap loop completed normally on interface: {}", interfaceName);
                } catch (InterruptedException | NotOpenException e) {
                    logger.warn("Pcap loop interrupted or handle closed on {}.", interfaceName, e);
                } catch (Exception e) {
                    logger.error("Unexpected error in pcap loop on {}:", interfaceName, e);
                } finally {
                    if (liveHandle != null && liveHandle.isOpen()) {
                        liveHandle.close();
                    }
                    liveHandle = null;
                    capturing.set(false);
                    logger.info("Packet capture thread stopped for {}", interfaceName);
                }
            });
        } catch (UnsatisfiedLinkError e) {
            capturing.set(false);
            logger.error("PCAP4J native library not available for live capture: {}", e.getMessage());
            logger.error("Please ensure Npcap is installed: https://npcap.com/");
            throw new RuntimeException("PCAP4J native library not available. Please install Npcap.", e);
        } catch (Exception e) {
            capturing.set(false);
            logger.error("Error starting live capture: {}", e.getMessage(), e);
            throw e;
        }
        } else {
            logger.warn("Capture already in progress or failed to start.");
        }
    }

    public void stopLiveCapture() {
        if (capturing.compareAndSet(true, false)) {
            logger.info("Attempting to stop live capture...");
            if (liveHandle != null && liveHandle.isOpen()) {
                try {
                    liveHandle.breakLoop();
                    logger.debug("Called breakLoop() on pcap handle.");
                } catch (NotOpenException e) {
                    logger.warn("Handle already closed when trying to break loop.");
                }
            }
            if (captureExecutor != null) {
                captureExecutor.shutdown();
                captureExecutor = null;
                logger.info("Capture executor shut down.");
            }
        } else {
            logger.info("Capture not currently running.");
        }
    }

    /**
     * Converts a Pcap4j Packet object into our simplified PacketInfo model.
     * Returns null if the packet is not an IP packet or cannot be parsed.
     */
    private PacketInfo convertPacketToInfo(Packet packet, Timestamp pcapTimestamp) {
        if (packet == null) return null;

        // CDP parsing: capture Device-ID/Platform TLVs from Cisco CDP frames (EtherType SNAP OUI 00:00:0C, type 0x2000)
        EthernetPacket snapEth = packet.get(EthernetPacket.class);
        if (snapEth != null && snapEth.getPayload() != null) {
            byte[] raw = snapEth.getPayload().getRawData();
            if (raw.length > 8 && raw[0] == (byte)0xAA && raw[1] == (byte)0xAA && raw[2] == (byte)0x03
             && raw[3] == 0x00 && raw[4] == 0x00 && raw[5] == 0x0C && raw[6] == 0x20 && raw[7] == 0x00) {
                ByteBuffer bb = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
                bb.position(8);
                String deviceId = null;
                String platform = null;
                while (bb.remaining() >= 4) {
                    int tlvType = bb.getShort() & 0xFFFF;
                    int tlvLen = bb.getShort() & 0xFFFF;
                    if (tlvLen > bb.remaining()) break;
                    byte[] val = new byte[tlvLen]; bb.get(val);
                    if (tlvType == 1) deviceId = new String(val, StandardCharsets.UTF_8).trim();
                    else if (tlvType == 5) platform = new String(val, StandardCharsets.UTF_8).trim();
                }
                String model = deviceId != null ? deviceId : platform;
                if (model != null) {
                    cdpModelMap.put(snapEth.getHeader().getSrcAddr().toString(), model);
                }
                return null; // skip IP parsing for pure CDP frames
            }
        }

        // Parse ARP packets
        ArpPacket arpPacket = packet.get(ArpPacket.class);
        if (arpPacket != null) {
            PacketInfo arpInfo = new PacketInfo();
            String srcProto = arpPacket.getHeader().getSrcProtocolAddr().getHostAddress();
            String dstProto = arpPacket.getHeader().getDstProtocolAddr().getHostAddress();
            arpInfo.setSourceIp(srcProto);
            arpInfo.setDestinationIp(dstProto);
            arpInfo.setSourcePort(0);
            arpInfo.setDestinationPort(0);
            arpInfo.setProtocol("ARP");
            arpInfo.setTimestamp(LocalDateTime.now());
            arpInfo.setPacketLength(packet.length());
            arpInfo.setPayloadInfo("ARP Operation: " + arpPacket.getHeader().getOperation().value());
            // Default fields
            arpInfo.setFlags("-");
            arpInfo.setSequenceNumber(0);
            arpInfo.setAcknowledgmentNumber(0);
            arpInfo.setWindowSize(0);
            arpInfo.setPacketType("ARP");
            arpInfo.setPacketSummary(String.format("ARP %s -> %s Operation=%d", srcProto, dstProto, arpPacket.getHeader().getOperation().value()));
            arpInfo.setSourceLevel("ARPLive");
            arpInfo.setDestinationLevel("ARPLive");
            arpInfo.setCommunicationType("ARP Capture");
            // ARP is L2 (never routed), so the sender hardware address is the
            // host's REAL MAC. Resolve its vendor by OUI instead of stamping the
            // literal "ARP", and keep the MACs so router detection sees them too.
            String arpSrcMac = arpPacket.getHeader().getSrcHardwareAddr().toString().toUpperCase();
            String arpDstMac = arpPacket.getHeader().getDstHardwareAddr().toString().toUpperCase();
            arpInfo.setSourceMac(arpSrcMac);
            arpInfo.setDestinationMac(arpDstMac);
            String arpSrcOUI = arpSrcMac.length() >= 8 ? arpSrcMac.substring(0, 8) : arpSrcMac;
            String arpDstOUI = arpDstMac.length() >= 8 ? arpDstMac.substring(0, 8) : arpDstMac;
            arpInfo.setSourceManufacturer(ouiMap.getOrDefault(arpSrcOUI, "Unknown"));
            arpInfo.setDestinationManufacturer(ouiMap.getOrDefault(arpDstOUI, "Unknown"));
            arpInfo.setSourceModel("Generic Device");
            arpInfo.setDestinationModel("Generic Device");
            return arpInfo;
        }

        // IEC 61850 GOOSE rides directly on Ethernet (EtherType 0x88B8), not IP,
        // so it is handled here (like ARP) before the IP check. GOOSE has no IP
        // addresses - use the source/destination MACs as the endpoint identity.
        EthernetPacket gooseEth = packet.get(EthernetPacket.class);
        if (gooseEth != null && gooseEth.getHeader().getType().value() == (short) 0x88B8
                && gooseEth.getPayload() != null) {
            byte[] raw = gooseEth.getPayload().getRawData();
            PacketInfo gooseInfo = new PacketInfo();
            String goSrcMac = gooseEth.getHeader().getSrcAddr().toString().toUpperCase();
            String goDstMac = gooseEth.getHeader().getDstAddr().toString().toUpperCase();
            String summary = GooseDissector.dissect(raw, gooseInfo);
            if (summary == null) return null;   // not a GOOSE PDU - drop (L2, no IP)
            gooseInfo.setSourceIp(goSrcMac);
            gooseInfo.setDestinationIp(goDstMac);
            gooseInfo.setSourcePort(0);
            gooseInfo.setDestinationPort(0);
            gooseInfo.setProtocol("GOOSE");
            gooseInfo.setTimestamp(pcapTimestamp != null ? pcapTimestamp.toLocalDateTime() : LocalDateTime.now());
            gooseInfo.setPacketLength(packet.length());
            gooseInfo.setPayloadInfo(summary);
            gooseInfo.setFlags("-");
            gooseInfo.setSequenceNumber(0);
            gooseInfo.setAcknowledgmentNumber(0);
            gooseInfo.setWindowSize(0);
            gooseInfo.setPacketType("GOOSE");
            gooseInfo.setSourceMac(goSrcMac);
            gooseInfo.setDestinationMac(goDstMac);
            gooseInfo.setPacketSummary(summary);
            // GOOSE lives at the substation process/control bus (Purdue L1).
            gooseInfo.setSourceLevel("Level 1");
            gooseInfo.setDestinationLevel("Level 1");
            gooseInfo.setCommunicationType("OT/ICS (GOOSE)");
            gooseInfo.setSourceManufacturer("Unknown");
            gooseInfo.setDestinationManufacturer("Unknown");
            gooseInfo.setSourceModel("IEC 61850 IED");
            gooseInfo.setDestinationModel("IEC 61850 IED");
            return gooseInfo;
        }

        IpPacket ipPacket = packet.get(IpPacket.class);
        if (ipPacket == null) return null; // Not an IP packet

        String srcIp = ipPacket.getHeader().getSrcAddr().getHostAddress();
        String dstIp = ipPacket.getHeader().getDstAddr().getHostAddress();
        String protocol = ipPacket.getHeader().getProtocol().name();
        int packetLength = packet.length(); // Full packet length
        LocalDateTime timestamp = (pcapTimestamp != null) 
                                ? pcapTimestamp.toLocalDateTime() 
                                : LocalDateTime.now(); // Use current time if pcap timestamp is null

        int srcPort = 0;
        int dstPort = 0;
        // This default is a last-resort label that should be overwritten by the
        // protocol-specific branches below. If the UI shows this, it means the
        // packet had no TCP/UDP/ICMP layer we could recognise (rare).
        String payloadInfo = "No recognisable payload";
        String flags = "-"; // Default flags
        int sequenceNumber = 0;
        int acknowledgmentNumber = 0;
        int windowSize = 0;

        // TCP Packet Details
        TcpPacket tcpPacket = ipPacket.get(TcpPacket.class);
        if (tcpPacket != null) {
            srcPort = tcpPacket.getHeader().getSrcPort().valueAsInt();
            dstPort = tcpPacket.getHeader().getDstPort().valueAsInt();
            sequenceNumber = tcpPacket.getHeader().getSequenceNumber();
            acknowledgmentNumber = tcpPacket.getHeader().getAcknowledgmentNumber();
            windowSize = tcpPacket.getHeader().getWindowAsInt();
            // Build flags string
            StringBuilder flagBuilder = new StringBuilder();
            if (tcpPacket.getHeader().getSyn()) flagBuilder.append("SYN ");
            if (tcpPacket.getHeader().getAck()) flagBuilder.append("ACK ");
            if (tcpPacket.getHeader().getFin()) flagBuilder.append("FIN ");
            if (tcpPacket.getHeader().getRst()) flagBuilder.append("RST ");
            if (tcpPacket.getHeader().getPsh()) flagBuilder.append("PSH ");
            if (tcpPacket.getHeader().getUrg()) flagBuilder.append("URG ");
            flags = flagBuilder.length() > 0 ? flagBuilder.toString().trim() : "-";
            // Detect IEC 60870-5-104 on TCP port 2404
            if ((srcPort == 2404 || dstPort == 2404) && tcpPacket.getPayload() != null) {
                protocol = "IEC104";
                byte[] raw = tcpPacket.getPayload().getRawData();
                if (raw != null && raw.length >= 6) { // Minimum IEC104 APDU length
                    ByteBuffer bb = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN);
                    int apciLength = bb.get() & 0xFF;
                    int typeId = bb.get() & 0xFF;
                    int numIx = bb.get() & 0xFF;
                    int cause = bb.get() & 0xFF;
                    int commonAddr = bb.get() & 0xFF;
                    
                    StringBuilder apduInfo = new StringBuilder();
                    apduInfo.append("IEC104 APDU: ");
                    
                    // APCI Type
                    String apciType = "";
                    if (apciLength == 4) apciType = "STARTDT";
                    else if (apciLength == 8) apciType = "STOPDT";
                    else if (apciLength == 12) apciType = "TEST";
                    else apciType = "I-Frame";
                    
                    apduInfo.append(apciType).append(" ");
                    
                    // Information Object Type
                    String infoType = "";
                    switch (typeId) {
                        case 1: infoType = "M_SP_NA_1 (Single Point)"; break;
                        case 3: infoType = "M_DP_NA_1 (Double Point)"; break;
                        case 9: infoType = "M_ME_NA_1 (Measured Value)"; break;
                        case 13: infoType = "M_ME_NC_1 (Float Value)"; break;
                        case 30: infoType = "M_SP_TB_1 (Single Point with Time)"; break;
                        case 45: infoType = "C_SC_NA_1 (Single Command)"; break;
                        case 58: infoType = "C_SE_NC_1 (Set Point Command)"; break;
                        case 100: infoType = "C_IC_NA_1 (Interrogation Command)"; break;
                        default: infoType = "Type " + typeId;
                    }
                    
                    apduInfo.append(infoType).append(" ");
                    
                    // Number of Information Objects
                    apduInfo.append("NumIX=").append(numIx).append(" ");
                    
                    // Cause of Transmission
                    String cot = "";
                    switch (cause) {
                        case 1: cot = "Periodic"; break;
                        case 2: cot = "Background"; break;
                        case 3: cot = "Spontaneous"; break;
                        case 4: cot = "Initialized"; break;
                        case 5: cot = "Request"; break;
                        case 6: cot = "Activation"; break;
                        case 7: cot = "Activation Confirmation"; break;
                        case 8: cot = "Deactivation"; break;
                        case 9: cot = "Deactivation Confirmation"; break;
                        case 10: cot = "Activation Termination"; break;
                        default: cot = "Cause " + cause;
                    }
                    
                    apduInfo.append("COT=").append(cot).append(" ");
                    
                    // Common Address
                    apduInfo.append("Addr=").append(commonAddr).append(" ");
                    
                    // Parse Information Objects if present
                    if (raw.length > 6) {
                        bb.position(6);
                        for (int i = 0; i < numIx && bb.remaining() >= 3; i++) {
                            int ioa = bb.get() & 0xFF;
                            ioa |= (bb.get() & 0xFF) << 8;
                            ioa |= (bb.get() & 0xFF) << 16;
                            
                            apduInfo.append("\nIOA=").append(ioa).append(" ");
                            
                            // Parse value based on type
                            switch (typeId) {
                                case 1: // M_SP_NA_1
                                    if (bb.remaining() >= 1) {
                                        int value = bb.get() & 0xFF;
                                        apduInfo.append("Value=").append((value & 0x01) == 1 ? "ON" : "OFF");
                                    }
                                    break;
                                case 3: // M_DP_NA_1
                                    if (bb.remaining() >= 1) {
                                        int value = bb.get() & 0xFF;
                                        String state = "";
                                        switch (value & 0x03) {
                                            case 0: state = "OFF"; break;
                                            case 1: state = "ON"; break;
                                            case 2: state = "INDETERMINATE"; break;
                                            case 3: state = "BAD"; break;
                                        }
                                        apduInfo.append("Value=").append(state);
                                    }
                                    break;
                                case 9: // M_ME_NA_1
                                    if (bb.remaining() >= 2) {
                                        int value = bb.getShort() & 0xFFFF;
                                        apduInfo.append("Value=").append(value);
                                    }
                                    break;
                                case 13: // M_ME_NC_1
                                    if (bb.remaining() >= 4) {
                                        float value = bb.getFloat();
                                        apduInfo.append("Value=").append(value);
                                    }
                                    break;
                            }
                        }
                    }
                    
                    payloadInfo = apduInfo.toString();
                } else {
                    payloadInfo = "IEC104 APDU Length: " + tcpPacket.getPayload().length();
                }
            } else if ((srcPort == 80 || dstPort == 80) && tcpPacket.getPayload() != null) {
                // Parse HTTP request/response first line
                byte[] raw = tcpPacket.getPayload().getRawData();
                if (raw != null) {
                    String text = new String(raw, StandardCharsets.UTF_8);
                    String[] lines = text.split("\r?\n");
                    
                    payloadInfo = lines.length > 0 ? "HTTP: " + lines[0] : "HTTP payload";
                } else {
                    payloadInfo = "HTTP (no payload)";
                }
            } else if (tcpPacket.getPayload() != null) {
                payloadInfo = "TCP Payload Length: " + tcpPacket.getPayload().length();
            } else {
                // No TCP payload - surface the control-segment role so the UI
                // stops showing "Payload not parsed" for handshake/keepalive.
                String fl = flags.trim();
                if (fl.equals("SYN"))            payloadInfo = "TCP handshake · SYN";
                else if (fl.contains("SYN") && fl.contains("ACK")) payloadInfo = "TCP handshake · SYN-ACK";
                else if (fl.contains("FIN") && fl.contains("ACK")) payloadInfo = "TCP close · FIN-ACK";
                else if (fl.contains("FIN"))     payloadInfo = "TCP close · FIN";
                else if (fl.contains("RST"))     payloadInfo = "TCP reset · RST";
                else if (fl.equals("ACK"))       payloadInfo = "TCP control · ACK (no data)";
                else if (fl.isEmpty() || fl.equals("-")) payloadInfo = "TCP control · no flags";
                else                              payloadInfo = "TCP control · [" + fl + "]";
            }
        } else {
            // UDP Packet Details
            UdpPacket udpPacket = ipPacket.get(UdpPacket.class);
            if (udpPacket != null) {
                srcPort = udpPacket.getHeader().getSrcPort().valueAsInt();
                dstPort = udpPacket.getHeader().getDstPort().valueAsInt();
                if (udpPacket.getPayload() != null) {
                    // Check for DNS packets
                    DnsPacket dns = packet.get(DnsPacket.class);
                    if (dns != null && dns.getHeader().getQuestions() != null && !dns.getHeader().getQuestions().isEmpty()) {
                        payloadInfo = "DNS Query: " + dns.getHeader().getQuestions().stream()
                            .map(q -> q.getQName().getName())
                            .collect(Collectors.joining(", "));
                    } else {
                        payloadInfo = "UDP Payload Length: " + udpPacket.getPayload().length();
                    }
                }
            } else {
                // ICMP Packet Details Check (now starts with 'if', not 'else if')
                if (ipPacket.getHeader().getProtocol() == IpNumber.ICMPV4 || ipPacket.getHeader().getProtocol() == IpNumber.ICMPV6) {
                    IcmpV4CommonPacket icmpV4 = packet.get(IcmpV4CommonPacket.class);
                    if (icmpV4 != null) {
                        // Construct a more informative summary for ICMP
                        payloadInfo = String.format("ICMPv4 Type=%s(%d), Code=%s(%d)",
                                icmpV4.getHeader().getType().name(),
                                icmpV4.getHeader().getType().value(),
                                icmpV4.getHeader().getCode().name(),
                                icmpV4.getHeader().getCode().value()
                        );
                    }
                    // TODO: Add specific ICMPv6 parsing if needed (IcmpV6CommonPacket)
                } else {
                    // Other IP protocols (payload not parsed in detail here)
                    payloadInfo = String.format("IP Protocol: %s (%d)",
                            ipPacket.getHeader().getProtocol().name(),
                            ipPacket.getHeader().getProtocol().value());
                }
            }
        }

        // Create PacketInfo using no-arg constructor and setters
        PacketInfo packetInfo = new PacketInfo();
        packetInfo.setSourceIp(srcIp);
        packetInfo.setDestinationIp(dstIp);
        packetInfo.setSourcePort(srcPort);
        packetInfo.setDestinationPort(dstPort);
        packetInfo.setProtocol(protocol);
        packetInfo.setTimestamp(timestamp); // Set LocalDateTime
        packetInfo.setPacketLength(packetLength);
        packetInfo.setPayloadInfo(payloadInfo); // Updated payloadInfo
        packetInfo.setFlags(flags);
        packetInfo.setSequenceNumber(sequenceNumber);
        packetInfo.setAcknowledgmentNumber(acknowledgmentNumber);
        packetInfo.setWindowSize(windowSize);
        packetInfo.setPacketType(ipPacket instanceof IpV4Packet ? "IPv4" : (ipPacket instanceof IpV6Packet ? "IPv6" : "IP"));
        packetInfo.setPacketSummary(String.format("%s %s%s -> %s%s Len=%d Flags=[%s] Seq=%d Ack=%d Win=%d",
                protocol,
                srcIp, srcPort != 0 ? ":" + srcPort : "",
                dstIp, dstPort != 0 ? ":" + dstPort : "",
                packetLength,
                flags,
                sequenceNumber,
                acknowledgmentNumber,
                windowSize
        )); // More detailed summary
        
        // Infer Purdue model levels from the ICS service port. The endpoint that
        // hosts a well-known ICS port is the field/control device (lower Purdue
        // level); its peer is the requesting client one level up. Traffic with no
        // ICS port is treated as IT/enterprise (L4/5).
        int srcLvl = purdueLevelForPort(srcPort);
        int dstLvl = purdueLevelForPort(dstPort);
        if (dstLvl >= 0) {
            packetInfo.setDestinationLevel(purdueLabel(dstLvl));
            packetInfo.setSourceLevel(purdueLabel(srcLvl >= 0 ? srcLvl : dstLvl + 1));
        } else if (srcLvl >= 0) {
            packetInfo.setSourceLevel(purdueLabel(srcLvl));
            packetInfo.setDestinationLevel(purdueLabel(srcLvl + 1));
        } else {
            packetInfo.setSourceLevel(purdueLabel(4));
            packetInfo.setDestinationLevel(purdueLabel(4));
        }
        boolean isIcsFlow = srcLvl >= 0 || dstLvl >= 0;
        packetInfo.setCommunicationType((isIcsFlow ? "OT/ICS" : "IT/Enterprise") + " (" + protocol + ")");
        
        // Determine manufacturer and model information
        EthernetPacket eth = packet.get(EthernetPacket.class);
        if (eth != null) {
            String srcMac = eth.getHeader().getSrcAddr().toString().toUpperCase();
            String dstMac = eth.getHeader().getDstAddr().toString().toUpperCase();
            String srcOUI = srcMac.length() >= 8 ? srcMac.substring(0, 8) : srcMac;
            String dstOUI = dstMac.length() >= 8 ? dstMac.substring(0, 8) : dstMac;

            // Keep the raw MACs so a later pass can spot router/gateway MACs that
            // forward for many IPs (routed frames carry the last-hop router's MAC,
            // not the origin host's - so its OUI must not become the host's vendor).
            packetInfo.setSourceMac(srcMac);
            packetInfo.setDestinationMac(dstMac);

            // Set manufacturers from OUI lookup
            packetInfo.setSourceManufacturer(ouiMap.getOrDefault(srcOUI, "Unknown"));
            packetInfo.setDestinationManufacturer(ouiMap.getOrDefault(dstOUI, "Unknown"));
            
            // Check for CDP/LLDP model info first
            String srcModel = cdpModelMap.getOrDefault(srcMac, lldpModelMap.getOrDefault(srcMac, "Unknown"));
            String dstModel = cdpModelMap.getOrDefault(dstMac, lldpModelMap.getOrDefault(dstMac, "Unknown"));
            
            // If no CDP/LLDP info, try protocol-based mapping
            if ("Unknown".equals(srcModel)) {
                srcModel = PROTOCOL_MODEL_MAP.getOrDefault(protocol, "Generic Device");
            }
            if ("Unknown".equals(dstModel)) {
                dstModel = PROTOCOL_MODEL_MAP.getOrDefault(protocol, "Generic Device");
            }
            
            // For specific protocols, try to extract more detailed model info
            if (tcpPacket != null) {
                // HTTP User-Agent analysis for device identification
                if ((srcPort == 80 || dstPort == 80) && tcpPacket.getPayload() != null) {
                    byte[] raw = tcpPacket.getPayload().getRawData();
                    if (raw != null) {
                        String text = new String(raw, StandardCharsets.UTF_8);
                        String[] lines = text.split("\r?\n");
                        
                        // Extract User-Agent for device identification
                        String userAgent = null;
                        for (String line : lines) {
                            if (line.toLowerCase().startsWith("user-agent:")) {
                                userAgent = line.substring(12).trim();
                                break;
                            }
                        }
                        
                        if (userAgent != null) {
                            String deviceModel = parseUserAgentForModel(userAgent);
                            if (deviceModel != null) {
                                if (srcPort == 80) {
                                    srcModel = deviceModel;
                                } else {
                                    dstModel = deviceModel;
                                }
                            }
                        }
                    }
                }
                
                // EtherNet/IP (CIP) on port 44818 - full DPI dissection of the
                // encapsulation command and the embedded CIP service (Get/Set
                // Attribute, Read/Write Tag, Forward Open, resets), plus the
                // legacy ListIdentity model extraction for asset discovery.
                if ((srcPort == 44818 || dstPort == 44818) && tcpPacket.getPayload() != null) {
                    byte[] raw = tcpPacket.getPayload().getRawData();
                    if (raw != null) {
                        String summary = EtherNetIpDissector.dissect(raw, srcPort, dstPort, packetInfo);
                        if (summary != null) {
                            packetInfo.setProtocol("ENIP");
                            packetInfo.setPayloadInfo(summary);
                            String enipModel = "EtherNet/IP Device";
                            if (srcPort == 44818) srcModel = enipModel;
                            if (dstPort == 44818) dstModel = enipModel;
                        }
                        CipIdentity id = parseCipIdentity(raw);
                        if (id != null) {
                            if (srcPort == 44818) {
                                srcModel = id.getModelString();
                            }
                            if (dstPort == 44818) {
                                dstModel = id.getModelString();
                            }
                        }
                    }
                }
                // DNP3 (IEEE 1815) on port 20000 - full DPI dissection of the
                // application function code (READ / WRITE / OPERATE / restarts)
                // and outstation Internal Indications (error flags).
                else if ((srcPort == 20000 || dstPort == 20000) && tcpPacket.getPayload() != null) {
                    byte[] raw = tcpPacket.getPayload().getRawData();
                    String summary = Dnp3Dissector.dissect(raw, srcPort, dstPort, packetInfo);
                    if (summary != null) {
                        packetInfo.setProtocol("DNP3");
                        packetInfo.setPayloadInfo(summary);
                        String dnpModel = "DNP3 device";   // match PROTOCOL_MODEL_MAP casing
                        if (srcPort == 20000) srcModel = dnpModel;
                        if (dstPort == 20000) dstModel = dnpModel;
                    }
                }
                // Modbus TCP on port 502 - full DPI dissection (function code,
                // register address, value, exception code, etc.)
                else if ((srcPort == 502 || dstPort == 502) && tcpPacket.getPayload() != null) {
                    byte[] raw = tcpPacket.getPayload().getRawData();
                    String summary = ModbusDissector.dissect(raw, srcPort, dstPort, packetInfo);
                    if (summary != null) {
                        // Promote protocol label + rewrite payloadInfo with the
                        // rich summary produced by the dissector.
                        packetInfo.setProtocol("MODBUS");
                        packetInfo.setPayloadInfo(summary);
                        String unitId = packetInfo.getDpiFields().get("unit_id");
                        String modbusModel = unitId != null ? "Modbus Unit " + unitId : "Modbus Device";
                        if (srcPort == 502) srcModel = modbusModel;
                        if (dstPort == 502) dstModel = modbusModel;
                        // Read Device Identification (FC 43 / MEI 0x0E) - if this
                        // frame carries the device identity, use the REAL vendor +
                        // model straight from the device (overrides the unit label
                        // and the OUI vendor guess).
                        String[] vm = parseModbusDeviceId(raw);
                        if (vm != null) {
                            if (srcPort == 502) {
                                if (vm[1] != null) srcModel = vm[1];
                                if (vm[0] != null) packetInfo.setSourceManufacturer(vm[0]);
                            } else {
                                if (vm[1] != null) dstModel = vm[1];
                                if (vm[0] != null) packetInfo.setDestinationManufacturer(vm[0]);
                            }
                            // A device-id response is sent BY the device (its src
                            // port is 502). Stamp the identity onto the packet so
                            // asset discovery can attach it to the right IP even if
                            // that IP was first seen in an earlier (request) packet.
                            if (srcPort == 502 && packetInfo.getDpiFields() != null) {
                                if (vm[0] != null) packetInfo.getDpiFields().put("device_vendor", vm[0]);
                                if (vm[1] != null) packetInfo.getDpiFields().put("device_model", vm[1]);
                            }
                        }
                    } else if (raw != null && raw.length >= 7) {
                        // Fallback: keep legacy Unit-ID-only behaviour so we
                        // never regress display when MBAP header is malformed.
                        int unitId = raw[6] & 0xFF;
                        String modbusModel = String.format("Modbus Unit %d", unitId);
                        if (srcPort == 502) srcModel = modbusModel;
                        if (dstPort == 502) dstModel = modbusModel;
                    }
                }
                // Siemens S7Comm on port 102 (ISO-on-TCP) - full DPI dissection
                // (ROSCTR, function code, area/DB/address, PLC control)
                else if ((srcPort == 102 || dstPort == 102) && tcpPacket.getPayload() != null) {
                    byte[] raw = tcpPacket.getPayload().getRawData();
                    String summary = S7CommDissector.dissect(raw, srcPort, dstPort, packetInfo);
                    if (summary != null) {
                        packetInfo.setProtocol("S7COMM");
                        packetInfo.setPayloadInfo(summary);
                        String s7Model = "Siemens S7 PLC";
                        if (srcPort == 102) srcModel = s7Model;
                        if (dstPort == 102) dstModel = s7Model;
                    } else {
                        // Port 102 is shared by S7comm and IEC 61850 MMS. When the
                        // S7 dissector declines, try MMS (ISO-on-TCP, BER PDU).
                        String mmsSummary = MmsDissector.dissect(raw, srcPort, dstPort, packetInfo);
                        if (mmsSummary != null) {
                            packetInfo.setProtocol("MMS");
                            packetInfo.setPayloadInfo(mmsSummary);
                            String mmsModel = "IEC 61850 IED";
                            if (srcPort == 102) srcModel = mmsModel;
                            if (dstPort == 102) dstModel = mmsModel;
                        }
                    }
                }
                // IEC 60870-5-104 on port 2404 - full DPI dissection
                // (APCI I/S/U frame, ASDU type id, cause of transmission,
                // common address, IOA, commands vs monitoring)
                else if ((srcPort == 2404 || dstPort == 2404) && tcpPacket.getPayload() != null) {
                    byte[] raw = tcpPacket.getPayload().getRawData();
                    String summary = IEC104Dissector.dissect(raw, srcPort, dstPort, packetInfo);
                    if (summary != null) {
                        packetInfo.setProtocol("IEC104");
                        packetInfo.setPayloadInfo(summary);
                    }
                    String iecModel = "IEC 60870-5-104 device"; // match PROTOCOL_MODEL_MAP casing
                    if (srcPort == 2404) {
                        srcModel = iecModel;
                    }
                    if (dstPort == 2404) {
                        dstModel = iecModel;
                    }
                }
                // OPC UA binary transport on port 4840 - DPI of the UACP message
                // type (Hello / OpenSecureChannel / Message / Error).
                else if ((srcPort == 4840 || dstPort == 4840) && tcpPacket.getPayload() != null) {
                    byte[] raw = tcpPacket.getPayload().getRawData();
                    String summary = OpcUaDissector.dissect(raw, srcPort, dstPort, packetInfo);
                    if (summary != null) {
                        packetInfo.setProtocol("OPCUA");
                        packetInfo.setPayloadInfo(summary);
                        String opcModel = "OPC UA Server";
                        if (srcPort == 4840) srcModel = opcModel;
                        if (dstPort == 4840) dstModel = opcModel;
                    }
                }
                // MQTT on port 1883 (plaintext) - DPI of the control-packet type
                // (CONNECT / PUBLISH / SUBSCRIBE / …), topic and CONNACK failures.
                else if ((srcPort == 1883 || dstPort == 1883) && tcpPacket.getPayload() != null) {
                    byte[] raw = tcpPacket.getPayload().getRawData();
                    String summary = MqttDissector.dissect(raw, srcPort, dstPort, packetInfo);
                    if (summary != null) {
                        packetInfo.setProtocol("MQTT");
                        packetInfo.setPayloadInfo(summary);
                        String mqttModel = "MQTT Broker/Client";
                        if (srcPort == 1883) srcModel = mqttModel;
                        if (dstPort == 1883) dstModel = mqttModel;
                    }
                }
                // SNMP on port 161/162
                else if ((srcPort == 161 || dstPort == 161 || srcPort == 162 || dstPort == 162) && tcpPacket.getPayload() != null) {
                    String snmpModel = "SNMP Device";
                    if (srcPort == 161 || srcPort == 162) {
                        srcModel = snmpModel;
                    }
                    if (dstPort == 161 || dstPort == 162) {
                        dstModel = snmpModel;
                    }
                }
                // Port-agnostic Modbus heuristic - last resort for Modbus
                // traffic on non-standard ports (Conpot defaults to 5020,
                // some OT dev setups use 1502). Only triggers when no other
                // protocol-specific branch above matched AND the MBAP header
                // looks legitimate (proto_id=0, length field sane).
                else if (!"MODBUS".equals(packetInfo.getProtocol())
                         && !"S7COMM".equals(packetInfo.getProtocol())
                         && tcpPacket.getPayload() != null) {
                    byte[] raw = tcpPacket.getPayload().getRawData();
                    if (raw != null && raw.length >= 8) {
                        int protoId = ((raw[2] & 0xFF) << 8) | (raw[3] & 0xFF);
                        int lenField = ((raw[4] & 0xFF) << 8) | (raw[5] & 0xFF);
                        if (protoId == 0 && lenField >= 2 && lenField <= raw.length - 6 + 1) {
                            String summary = ModbusDissector.dissect(raw, srcPort, dstPort, packetInfo);
                            if (summary != null) {
                                packetInfo.setProtocol("MODBUS");
                                packetInfo.setPayloadInfo(summary);
                                String unitId = packetInfo.getDpiFields().get("unit_id");
                                String modbusModel = unitId != null ? "Modbus Unit " + unitId : "Modbus Device";
                                srcModel = modbusModel;
                                dstModel = modbusModel;
                            }
                        }
                    }
                }
            }

            // BACnet/IP over UDP 47808 - full DPI of the APDU service
            // (ReadProperty / WriteProperty / Who-Is / I-Am, errors). BACnet is
            // UDP so it is dissected here rather than in the TCP chain above.
            if (tcpPacket == null && (srcPort == 47808 || dstPort == 47808)) {
                UdpPacket bacUdp = packet.get(UdpPacket.class);
                if (bacUdp != null && bacUdp.getPayload() != null) {
                    byte[] raw = bacUdp.getPayload().getRawData();
                    String summary = BacnetDissector.dissect(raw, srcPort, dstPort, packetInfo);
                    if (summary != null) {
                        packetInfo.setProtocol("BACNET");
                        packetInfo.setPayloadInfo(summary);
                        String bacModel = "BACnet device";
                        if (srcPort == 47808) srcModel = bacModel;
                        if (dstPort == 47808) dstModel = bacModel;
                    }
                }
            }

            packetInfo.setSourceModel(srcModel);
            packetInfo.setDestinationModel(dstModel);
        } else {
            packetInfo.setSourceManufacturer("Unknown");
            packetInfo.setDestinationManufacturer("Unknown");
            packetInfo.setSourceModel("Unknown");
            packetInfo.setDestinationModel("Unknown");
        }
        
        // LLDP parsing: capture System Description TLV from LLDP frames (EtherType 0x88CC)
        EthernetPacket lldpEth = packet.get(EthernetPacket.class);
        if (lldpEth != null && lldpEth.getPayload() != null && lldpEth.getHeader().getType().value() == 0x88CC) {
            byte[] raw = lldpEth.getPayload().getRawData();
            ByteBuffer bb = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN);
            
            while (bb.remaining() >= 2) {
                int tlvType = bb.get() & 0xFF;
                int tlvLen = bb.get() & 0xFF;
                if (tlvLen > bb.remaining()) break;
                
                byte[] val = new byte[tlvLen];
                bb.get(val);
                
                // System Description TLV (Type 6)
                if (tlvType == 6) {
                    String systemDesc = new String(val, StandardCharsets.UTF_8).trim();
                    if (!systemDesc.isEmpty()) {
                        lldpModelMap.put(lldpEth.getHeader().getSrcAddr().toString(), systemDesc);
                    }
                }
                // System Name TLV (Type 5) - alternative model info
                else if (tlvType == 5) {
                    String systemName = new String(val, StandardCharsets.UTF_8).trim();
                    if (!systemName.isEmpty()) {
                        lldpModelMap.put(lldpEth.getHeader().getSrcAddr().toString(), systemName);
                    }
                }
            }
            return null; // skip IP parsing for pure LLDP frames
        }
        
        return packetInfo;
    }

    /**
     * Parses User-Agent string to extract device model information
     */
    private String parseUserAgentForModel(String userAgent) {
        if (userAgent == null || userAgent.isEmpty()) {
            return null;
        }
        
        String ua = userAgent.toLowerCase();
        
        // Siemens devices
        if (ua.contains("simatic") || ua.contains("siemens")) {
            if (ua.contains("s7-1200")) return "SIMATIC S7-1200";
            if (ua.contains("s7-1500")) return "SIMATIC S7-1500";
            if (ua.contains("s7-300")) return "SIMATIC S7-300";
            if (ua.contains("s7-400")) return "SIMATIC S7-400";
            return "Siemens Device";
        }
        
        // Rockwell/Allen-Bradley devices
        if (ua.contains("allen-bradley") || ua.contains("rockwell")) {
            if (ua.contains("controllogix")) return "ControlLogix";
            if (ua.contains("compactlogix")) return "CompactLogix";
            if (ua.contains("micrologix")) return "MicroLogix";
            return "Allen-Bradley Device";
        }
        
        // Schneider Electric devices
        if (ua.contains("schneider") || ua.contains("modicon")) {
            if (ua.contains("m340")) return "Modicon M340";
            if (ua.contains("m580")) return "Modicon M580";
            if (ua.contains("premium")) return "Modicon Premium";
            return "Schneider Device";
        }
        
        // Generic industrial web servers
        if (ua.contains("embedded") || ua.contains("industrial")) {
            return "Industrial Web Server";
        }
        
        return null;
    }

    /**
     * Parses CIP Identity (ListIdentity) response from EtherNet/IP payload.
     */
    private CipIdentity parseCipIdentity(byte[] data) {
        ByteBuffer bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        final int ENIP_HEADER_LEN = 24;
        if (data.length < ENIP_HEADER_LEN + 8) return null;
        bb.position(ENIP_HEADER_LEN);
        int vendorId = bb.getShort() & 0xFFFF;
        int deviceType = bb.getShort() & 0xFFFF;
        int productCode = bb.getShort() & 0xFFFF;
        int majorRev = bb.get() & 0xFF;
        int minorRev = bb.get() & 0xFF;
        String vendor = CIP_VENDOR_MAP.getOrDefault(vendorId, "VendorID:" + vendorId);
        return new CipIdentity(vendor, deviceType, productCode, majorRev, minorRev);
    }

    private static class CipIdentity {
        private final String vendor;
        private final int deviceType, productCode, majorRev, minorRev;
        public CipIdentity(String vendor, int deviceType, int productCode, int majorRev, int minorRev) {
            this.vendor = vendor;
            this.deviceType = deviceType;
            this.productCode = productCode;
            this.majorRev = majorRev;
            this.minorRev = minorRev;
        }
        public String getModelString() {
            return String.format("%s D:%d P:%d v%d.%d", vendor, deviceType, productCode, majorRev, minorRev);
        }
    }

    @PreDestroy
    public void onDestroy() {
        logger.info("PcapAnalysisService shutting down, stopping capture...");
        stopLiveCapture();
        
        // Cleanup WebSocket handler if available
        if (packetHandler != null) {
            try {
                packetHandler.cleanup();
            } catch (Exception e) {
                logger.warn("Error cleaning up WebSocket handler: {}", e.getMessage());
            }
        }
    }

    /**
     * Detect and save new assets from packet analysis
     */
    public void detectAndSaveAssets(List<PacketInfo> packets) {
        logger.info("Starting asset detection from {} packets", packets.size());

        // NOTE: the detected-IP/MAC/hostname tracking is cleared ONCE per upload by
        // the caller (before the window loop), NOT here. Clearing it per window made
        // every window re-run assetExistsByIpAddress for IPs an earlier window had
        // already resolved - needless DB round-trips that pile up on multi-window
        // (large / many-IP) captures. Keeping the sets across an upload's windows
        // also prevents the same new IP in two windows from creating two assets.

        // Pre-pass: work out the ICS protocol each device actually speaks. A
        // device's packets include TCP handshakes, so the first packet seen for
        // an IP is often "TCP"; we want the industrial protocol (MODBUS, IEC104,
        // ...) so deception coverage can map the discovered asset.
        runIpProtocol.clear();
        for (PacketInfo p : packets) {
            if (!isIcsProtocol(p.getProtocol())) continue;
            if (p.getSourceIp() != null) runIpProtocol.putIfAbsent(p.getSourceIp(), p.getProtocol());
            if (p.getDestinationIp() != null) runIpProtocol.putIfAbsent(p.getDestinationIp(), p.getProtocol());
        }

        // Pre-pass 1b: infer each device's Purdue level from protocol + port + role.
        // The endpoint that LISTENS on a well-known ICS service port is the
        // server/responder (a controller/outstation at the lower level); its peer
        // is the client/initiator one level up (SCADA/HMI/engineering). When the
        // port is non-standard we fall back to the ICS protocol the flow speaks.
        // We keep the LOWEST (most control-authoritative) level seen for each IP,
        // so a device that is ever a controller is classified as one even if it
        // also acts as a client elsewhere. This never invents L0 (process-bus /
        // field instruments are not individually IP-addressable on the wire) or a
        // DMZ - those require a subnet/location signal, handled separately.
        runIpIcsLevel.clear();
        for (PacketInfo p : packets) {
            String sIp = p.getSourceIp(), dIp = p.getDestinationIp();
            int sLvl = purdueLevelForPort(p.getSourcePort());
            int dLvl = purdueLevelForPort(p.getDestinationPort());
            Integer serverLvl = null;
            String serverIp = null, clientIp = null;
            if (dLvl >= 0) {                 // destination hosts the ICS port -> server
                serverLvl = dLvl; serverIp = dIp; clientIp = sIp;
            } else if (sLvl >= 0) {          // source hosts the ICS port -> server
                serverLvl = sLvl; serverIp = sIp; clientIp = dIp;
            } else if (isIcsProtocol(p.getProtocol())) {
                int b = levelFromIcsProtocol(p.getProtocol());
                if (b >= 0) {                // odd port: assume destination is the server
                    serverLvl = b; serverIp = dIp; clientIp = sIp;
                }
            }
            if (serverLvl == null) continue;
            recordIcsLevel(serverIp, serverLvl);            // controller / outstation
            recordIcsLevel(clientIp, Math.min(3, serverLvl + 1)); // supervisory, never pushed to enterprise
        }

        // Pre-pass 1c: industrial DMZ via cross-subnet bridge detection. A host
        // that exchanges traffic with BOTH the OT side (a control/supervisory
        // peer, level 0-2) and the IT/enterprise side (an operations/enterprise
        // peer or a plain IT host) ACROSS a subnet boundary is a boundary device:
        // a historian, OPC tunnel, jump host or patch server on the DMZ. Only
        // cross-/24 flows count (intra-subnet OT chatter is not a boundary), and
        // a field controller (level 0/1) is never reclassified as DMZ. Needs
        // runIpIcsLevel (pre-pass 1b) to be fully populated first.
        runDmzBridgeIps.clear();
        Set<String> otBridge = new HashSet<>();
        Set<String> itBridge = new HashSet<>();
        for (PacketInfo p : packets) {
            String sIp = p.getSourceIp(), dIp = p.getDestinationIp();
            if (sIp == null || dIp == null) continue;
            if (!looksLikeRoutableHost(sIp) || !looksLikeRoutableHost(dIp)) continue;
            if (sameSubnet24(sIp, dIp)) continue; // boundary-crossing flows only
            Integer ls = runIpIcsLevel.get(sIp);
            Integer ld = runIpIcsLevel.get(dIp);
            boolean sOt = ls != null && ls <= 2;
            boolean sEnt = ls == null || ls >= 3;
            boolean dOt = ld != null && ld <= 2;
            boolean dEnt = ld == null || ld >= 3;
            // Attribute each endpoint by the side its peer sits on.
            if (dOt) otBridge.add(sIp);
            if (dEnt) itBridge.add(sIp);
            if (sOt) otBridge.add(dIp);
            if (sEnt) itBridge.add(dIp);
        }
        for (String ip : otBridge) {
            if (!itBridge.contains(ip)) continue;      // must straddle both sides
            Integer lvl = runIpIcsLevel.get(ip);
            if (lvl != null && lvl <= 1) continue;     // field controller, never DMZ
            runDmzBridgeIps.add(ip);
        }
        if (!runDmzBridgeIps.isEmpty()) {
            logger.info("DMZ bridge detection: {} host(s) straddle the OT/IT boundary across subnets",
                    runDmzBridgeIps.size());
        }

        // Pre-pass 2: attach any device-identity (vendor/model) read from a
        // device-id exchange to the responding device's IP, so the asset carries
        // the real identity no matter which packet first triggered discovery.
        runIpDeviceId.clear();
        for (PacketInfo p : packets) {
            if (p.getDpiFields() == null || p.getSourceIp() == null) continue;
            String dv = p.getDpiFields().get("device_vendor");
            String dm = p.getDpiFields().get("device_model");
            if (dv != null || dm != null) runIpDeviceId.putIfAbsent(p.getSourceIp(), new String[]{dv, dm});
        }

        // Pre-pass 3: bind each IP to its Ethernet source MAC and flag router MACs.
        // In a capture taken behind an L3 device, every routed frame's source MAC is
        // the last-hop router's, so a single MAC appears as the source for dozens of
        // IPs. Attributing that MAC's OUI (e.g. Cisco) to all those hosts is wrong -
        // we flag such MACs so the OUI vendor guess is dropped for the hosts behind
        // them (their true vendor is simply unknown from the wire).
        runIpToMac.clear();
        runRouterMacs.clear();
        Map<String, Set<String>> macToIps = new HashMap<>();
        for (PacketInfo p : packets) {
            // Source side: srcMac <-> srcIp
            String sMac = p.getSourceMac(), sIp = p.getSourceIp();
            if (sMac != null && !sMac.isEmpty() && sIp != null && !sIp.isEmpty()) {
                runIpToMac.putIfAbsent(sIp, sMac);
                macToIps.computeIfAbsent(sMac, k -> new HashSet<>()).add(sIp);
            }
            // Destination side: on a routed frame the dstMac is the next-hop
            // router too, so include it to catch hosts only ever seen as targets.
            String dMac = p.getDestinationMac(), dIp = p.getDestinationIp();
            if (dMac != null && !dMac.isEmpty() && dIp != null && !dIp.isEmpty()) {
                runIpToMac.putIfAbsent(dIp, dMac);
                macToIps.computeIfAbsent(dMac, k -> new HashSet<>()).add(dIp);
            }
        }
        for (Map.Entry<String, Set<String>> e : macToIps.entrySet()) {
            if (e.getValue().size() > ROUTER_MAC_IP_THRESHOLD) runRouterMacs.add(e.getKey());
        }
        // For each non-router MAC, pick a routable IP as the device's primary, so
        // an fe80:: link-local seen on the same NIC folds into it (no duplicate).
        runMacPrimaryIp.clear();
        for (Map.Entry<String, Set<String>> e : macToIps.entrySet()) {
            if (runRouterMacs.contains(e.getKey())) continue;
            for (String candidate : e.getValue()) {
                if (!isLinkLocalV6(candidate)) { runMacPrimaryIp.put(e.getKey(), candidate); break; }
            }
        }
        // Record the uplink/gateway vendor for each host behind a router MAC, from
        // that MAC's OUI - a topology hint (which switch aggregates the host),
        // kept separate from the host's own (Unknown) vendor.
        runIpGatewayVendor.clear();
        for (Map.Entry<String, String> e : runIpToMac.entrySet()) {
            String mac = e.getValue();
            if (!runRouterMacs.contains(mac)) continue;
            String oui = mac.length() >= 8 ? mac.substring(0, 8) : mac;
            String gwVendor = ouiMap.get(oui);
            if (gwVendor != null && !gwVendor.isEmpty()) runIpGatewayVendor.put(e.getKey(), gwVendor);
        }
        if (!runRouterMacs.isEmpty()) {
            logger.info("Identified {} router/gateway MAC(s) forwarding for many IPs; "
                    + "their OUI vendor will not be attributed to the hosts behind them",
                    runRouterMacs.size());
        }

        List<AssetDTO> newAssets = new ArrayList<>();

        for (PacketInfo packet : packets) {
            // Detect source asset
            detectAssetFromPacket(packet, packet.getSourceIp(), packet.getSourceManufacturer(), 
                                packet.getSourceModel(), packet.getSourceLevel(), newAssets);
            
            // Detect destination asset
            detectAssetFromPacket(packet, packet.getDestinationIp(), packet.getDestinationManufacturer(), 
                                packet.getDestinationModel(), packet.getDestinationLevel(), newAssets);
        }
        
        // Save new assets to database
        if (!newAssets.isEmpty()) {
            saveNewAssets(newAssets);
        }
        
        logger.info("Asset detection completed. Found {} new assets", newAssets.size());
    }

    /**
     * Detect asset from packet information
     */
    /**
     * True for addresses that are not individual hosts and must never become
     * assets: IPv4 multicast/reserved (224.0.0.0/4 and up), the limited broadcast
     * 255.255.255.255, /24-style subnet broadcasts (.255), IPv6 multicast
     * (ff00::/8) and the unspecified/zero address.
     */
    private boolean isNonHostAddress(String ip) {
        if (ip == null || ip.isEmpty()) return true;
        String s = ip.trim().toLowerCase();
        if (s.equals("0.0.0.0") || s.equals("::")) return true;
        if (s.replace(":", "").replace("0", "").isEmpty()) return true; // all-zero IPv6
        if (s.startsWith("ff")) return true;                             // IPv6 multicast
        if (s.indexOf('.') > 0 && s.indexOf(':') < 0) {                  // IPv4
            try {
                int first = Integer.parseInt(s.substring(0, s.indexOf('.')));
                if (first >= 224) return true;                           // multicast + reserved/broadcast
            } catch (NumberFormatException ignore) { /* not dotted-decimal */ }
            if (s.endsWith(".255")) return true;                         // /24 subnet broadcast
        }
        return false;
    }

    /** True for an IPv6 link-local address (fe80::/10). */
    private boolean isLinkLocalV6(String ip) {
        if (ip == null) return false;
        String s = ip.trim().toLowerCase();
        return s.startsWith("fe8") || s.startsWith("fe9") || s.startsWith("fea") || s.startsWith("feb");
    }

    private void detectAssetFromPacket(PacketInfo packet, String ipAddress, String manufacturer,
                                     String model, String level, List<AssetDTO> newAssets) {
        
        // Skip if IP is null, empty, or already detected
        if (ipAddress == null || ipAddress.isEmpty() || detectedIpAddresses.contains(ipAddress)) {
            return;
        }

        // Skip addresses that are not individual hosts (multicast, broadcast,
        // unspecified/zero) - these are group/link addresses, not devices.
        if (isNonHostAddress(ipAddress)) {
            return;
        }

        // Fold an fe80:: link-local address into the same NIC's routable IP so the
        // device is not counted twice (dedup by the MAC seen on both).
        if (isLinkLocalV6(ipAddress)) {
            String mac = runIpToMac.get(ipAddress);
            String primary = mac == null ? null : runMacPrimaryIp.get(mac);
            if (primary != null && !primary.equals(ipAddress)) {
                return;
            }
        }

        // Skip private IPs for external assets (but allow internal asset detection)
        if (isPrivateIp(ipAddress) && !isValidInternalAsset(ipAddress, manufacturer, model)) {
            return;
        }
        
        // Check if asset already exists in database
        if (assetService.assetExistsByIpAddress(ipAddress)) {
            // Even though the asset is already known, an earlier ingest may
            // have stamped it with the placeholder Purdue level (everything
            // bucketed to LEVEL_3 because the dissector emitted "Live"
            // before inferPurdueLevel landed). Rules like
            // dpi.unauthorized_write are silent for those legacy rows.
            // Upgrade them in-place when the IP subnet maps to a *different*
            // (and more accurate) level than what's currently stored.
            upgradePurdueLevelIfMisaligned(ipAddress);
            detectedIpAddresses.add(ipAddress);
            return;
        }
        
        // Drop the OUI vendor guess when this IP's frames ride a router/gateway
        // MAC (routed traffic carries the last-hop router's MAC, not the host's).
        // A real device-identity vendor (MODBUS FC43, CDP, ...) still wins inside
        // createAssetFromPacketInfo; this only clears the misleading OUI guess.
        String macForIp = runIpToMac.get(ipAddress);
        if (macForIp != null && runRouterMacs.contains(macForIp)) {
            manufacturer = "Unknown";
        }

        // Create new asset
        AssetDTO asset = createAssetFromPacketInfo(ipAddress, manufacturer, model, level, packet);
        
        if (asset != null) {
            newAssets.add(asset);
            detectedIpAddresses.add(ipAddress);
            logger.debug("Detected new asset: {} ({})", ipAddress, asset.getName());
        }
    }

    /**
     * Create AssetDTO from packet information
     */
    private AssetDTO createAssetFromPacketInfo(String ipAddress, String manufacturer, String model, 
                                             String level, PacketInfo packet) {
        
        AssetDTO asset = new AssetDTO();

        // Real device identity from a device-id exchange (e.g. MODBUS FC43) wins
        // over the OUI vendor guess and the per-packet unit label - and applies
        // even if this IP was first seen in a packet that did not carry it.
        String[] devId = runIpDeviceId.get(ipAddress);
        if (devId != null) {
            if (devId[0] != null) manufacturer = devId[0];
            if (devId[1] != null) model = devId[1];
        }

        // If we still have no real model, use an honest label based on the ICS
        // protocol the device actually speaks ("MODBUS device") rather than a
        // bare, transport-derived "Generic Device".
        String icsProto = runIpProtocol.getOrDefault(ipAddress, packet.getProtocol());
        if (model == null || model.isEmpty() || "Unknown".equalsIgnoreCase(model)
                || "Generic Device".equalsIgnoreCase(model)) {
            model = PROTOCOL_MODEL_MAP.getOrDefault(icsProto == null ? "" : icsProto.toUpperCase(), model);
        }

        // Basic information
        asset.setIpAddress(ipAddress);
        asset.setName(generateAssetName(ipAddress, manufacturer, model));
        asset.setDescription(generateAssetDescription(ipAddress, manufacturer, model, level));
        // Record the ICS protocol observed on the wire so deception coverage can
        // map this discovered device even when its OUI vendor (a NIC maker like
        // Intel/VMware) says nothing about the protocol it speaks. Prefer the
        // industrial protocol resolved in the pre-pass over the triggering
        // packet's transport (often just "TCP").
        asset.setProtocol(runIpProtocol.getOrDefault(ipAddress, packet.getProtocol()));
        
        // Asset type and category based on manufacturer, model and the ICS
        // protocol the device actually speaks (icsProto). Using the triggering
        // packet's transport (often "TCP"/"UDP") here misclassified IEC-104/Modbus
        // devices as OTHER whenever discovery fired on a handshake packet before
        // the industrial protocol was seen.
        Asset.AssetType assetType = determineAssetType(manufacturer, model, icsProto);
        Asset.AssetCategory assetCategory = determineAssetCategory(assetType, level);
        // Purdue level: prefer an explicit LEVEL_X string from the dissector;
        // otherwise infer from the IP subnet so the OTShield demo lab
        // (10.10.0.x=L0, 10.10.1.x=L2 HMI, 10.10.2.x=L1 PLC, 10.20.0.x=L3)
        // classifies newly-discovered hosts correctly. Without this, rules
        // like dpi.unauthorized_write that depend on Purdue levels stay silent
        // because every auto-detected asset defaults to LEVEL_3.
        Asset.PurdueLevel purdueLevel = inferPurdueLevel(level, ipAddress);
        // Industrial DMZ: a host bridging the OT and IT sides across subnets sits
        // on the DMZ (L3.5). Promote it so the topology groups it there, but never
        // reclassify a field controller (L0/L1) - a PLC talking to a historian is
        // still a PLC.
        boolean isDmzBridge = runDmzBridgeIps.contains(ipAddress)
                && purdueLevel != Asset.PurdueLevel.LEVEL_0
                && purdueLevel != Asset.PurdueLevel.LEVEL_1;
        if (isDmzBridge) {
            purdueLevel = Asset.PurdueLevel.LEVEL_4; // industrial DMZ
        }

        asset.setAssetType(assetType);
        asset.setAssetCategory(assetCategory);
        asset.setPurdueLevel(purdueLevel);
        if (isDmzBridge) {
            asset.setLocation(DMZ_LOCATION_HINT); // routes the node into the DMZ zone
        }
        
        // Manufacturer and model information
        asset.setManufacturer(manufacturer != null ? manufacturer : "Unknown");
        asset.setModel(model != null ? model : "Unknown");
        
        // Criticality based on Purdue level and asset type
        Asset.CriticalityLevel criticalityLevel = determineCriticalityLevel(purdueLevel, assetType);
        asset.setCriticalityLevel(criticalityLevel);
        
        // Risk score based on criticality and vulnerabilities
        int riskScore = calculateRiskScore(criticalityLevel, assetType, purdueLevel);
        asset.setRiskScore(riskScore);
        
        // Default values
        asset.setIsActive(true);
        // Liveness is NOT assessed for a device discovered from a capture file -
        // we saw it in past traffic (lastSeen), not a live heartbeat. Leave online
        // status unknown (null) rather than fabricating "Online".
        asset.setIsOnline(null);
        asset.setMonitoringStatus(Asset.MonitoringStatus.NOT_MONITORED);
        asset.setBackupStatus(Asset.BackupStatus.NOT_CONFIGURED);
        asset.setVulnerabilityCount(0);
        
        // Tags
        List<String> tags = new ArrayList<>();
        if (manufacturer != null && !manufacturer.equals("Unknown")) {
            tags.add(manufacturer.toLowerCase().replace(" ", "-"));
        }
        if (model != null && !model.equals("Unknown")) {
            tags.add(model.toLowerCase().replace(" ", "-"));
        }
        tags.add(assetType.name().toLowerCase());
        tags.add(purdueLevel.name().toLowerCase());
        tags.add("auto-detected");
        // Uplink/gateway hint: which switch/router this host sits behind. Recorded
        // separately from the (Unknown) host vendor - honest topology context, not
        // a device-brand claim. Mirrors how Wireshark shows the L2 MAC vendor.
        String gwVendor = runIpGatewayVendor.get(ipAddress);
        if (gwVendor != null && !gwVendor.isEmpty()) {
            tags.add("gateway:" + gwVendor.toLowerCase().replaceAll("[^a-z0-9]+", "-").replaceAll("(^-|-$)", ""));
            String desc = asset.getDescription();
            asset.setDescription((desc == null ? "" : desc + " ") + "Behind " + gwVendor + " L2 uplink.");
        }
        asset.setTags(tags);

        return asset;
    }

    /**
     * Save new assets to database
     */
    private void saveNewAssets(List<AssetDTO> newAssets) {
        logger.info("Saving {} new assets to database", newAssets.size());
        
        for (AssetDTO asset : newAssets) {
            try {
                AssetDTO savedAsset = assetService.createAsset(asset);
                logger.info("Saved new asset: {} ({})", savedAsset.getName(), savedAsset.getIpAddress());
            } catch (Exception e) {
                logger.error("Error saving asset {}: {}", asset.getIpAddress(), e.getMessage());
            }
        }
    }

    /**
     * Generate asset name from IP and manufacturer/model
     */
    private String generateAssetName(String ipAddress, String manufacturer, String model) {
        String ip = ipAddress.replace(".", "-");
        boolean hasVendor = manufacturer != null && !manufacturer.equals("Unknown");
        boolean hasModel = model != null && !model.isEmpty() && !model.equals("Unknown")
                && !model.equalsIgnoreCase("Generic Device");
        if (hasVendor && hasModel) return String.format("%s-%s-%s", manufacturer, model, ip);
        if (hasVendor)             return String.format("%s-Device-%s", manufacturer, ip);
        // Vendor unknown (e.g. host behind a router) but the wire tells us the
        // role - surface it so the asset reads "Unknown-IEC 60870-5-104 device-x"
        // rather than a bare "Unknown-Device".
        if (hasModel)              return String.format("Unknown-%s-%s", model, ip);
        return String.format("Unknown-Device-%s", ip);
    }

    /**
     * Generate asset description
     */
    private String generateAssetDescription(String ipAddress, String manufacturer, String model, String level) {
        StringBuilder description = new StringBuilder();
        
        if (manufacturer != null && !manufacturer.equals("Unknown")) {
            description.append(manufacturer);
            if (model != null && !model.equals("Unknown")) {
                description.append(" ").append(model);
            }
        } else {
            description.append("Unknown device");
        }
        
        description.append(" at IP ").append(ipAddress);
        
        if (level != null && !level.isEmpty()) {
            description.append(" in ").append(level);
        }
        
        description.append(" (Auto-detected from network traffic)");
        
        return description.toString();
    }

    /**
     * Determine asset type based on manufacturer, model, and protocol
     */
    private Asset.AssetType determineAssetType(String manufacturer, String model, String protocol) {
        if (manufacturer != null) {
            String manufLower = manufacturer.toLowerCase();
            String modelLower = model != null ? model.toLowerCase() : "";
            
            // PLC detection
            if (manufLower.contains("siemens") && modelLower.contains("simatic")) {
                return Asset.AssetType.PLC;
            }
            if (manufLower.contains("rockwell") || manufLower.contains("allen-bradley")) {
                if (modelLower.contains("logix") || modelLower.contains("micrologix")) {
                    return Asset.AssetType.PLC;
                }
            }
            if (manufLower.contains("schneider") && modelLower.contains("modicon")) {
                return Asset.AssetType.PLC;
            }
            
            // HMI detection
            if (modelLower.contains("panelview") || modelLower.contains("hmi")) {
                return Asset.AssetType.HMI;
            }
            
            // SCADA detection
            if (modelLower.contains("wincc") || modelLower.contains("scada")) {
                return Asset.AssetType.SCADA;
            }
            
            // Network device detection
            if (manufLower.contains("cisco")) {
                if (modelLower.contains("router") || modelLower.contains("isr")) {
                    return Asset.AssetType.ROUTER;
                }
                if (modelLower.contains("switch") || modelLower.contains("catalyst")) {
                    return Asset.AssetType.SWITCH;
                }
                if (modelLower.contains("firewall") || modelLower.contains("asa")) {
                    return Asset.AssetType.FIREWALL;
                }
            }
            
            // Server detection
            if (modelLower.contains("server") || modelLower.contains("proliant")) {
                return Asset.AssetType.SERVER;
            }
        }
        
        // Protocol-based detection. ICS protocols map to field/control devices.
        // Uses contains() so name variants ("IEC 60870-5-104", "S7Comm",
        // "EtherNet/IP", ...) match instead of falling through to OTHER.
        if (protocol != null) {
            String p = protocol.toUpperCase();
            if (p.contains("IEC") && (p.contains("104") || p.contains("101") || p.contains("60870"))) {
                return Asset.AssetType.RTU;   // IEC 60870-5-101/104 telecontrol -> RTU
            }
            if (p.contains("DNP3")) return Asset.AssetType.RTU;    // DNP3 telecontrol -> RTU
            if (p.contains("MODBUS")) return Asset.AssetType.PLC;
            if (p.contains("S7")) return Asset.AssetType.PLC;      // S7Comm (Siemens PLC)
            if (p.contains("ENIP") || p.contains("ETHERNET/IP") || p.contains("ETHERNET_IP") || p.contains("CIP")) {
                return Asset.AssetType.PLC;   // EtherNet/IP (Rockwell)
            }
            if (p.contains("PROFINET")) return Asset.AssetType.PLC;
            if (p.contains("BACNET")) return Asset.AssetType.PLC;  // building controller
            if (p.contains("OPC")) return Asset.AssetType.SCADA;   // OPC UA/DA
            switch (p) {
                case "HTTP":
                case "HTTPS":
                    return Asset.AssetType.APPLICATION;
                case "SNMP":
                    return Asset.AssetType.IDS_IPS;
                default:
                    break;
            }
        }
        
        return Asset.AssetType.OTHER;
    }

    /**
     * Determine asset category based on asset type and level
     */
    private Asset.AssetCategory determineAssetCategory(Asset.AssetType assetType, String level) {
        switch (assetType) {
            case PLC:
            case HMI:
            case SCADA:
            case RTU:
            case DCS:
                return Asset.AssetCategory.CONTROL_SYSTEM;
            case ROUTER:
            case SWITCH:
                return Asset.AssetCategory.NETWORK_INFRASTRUCTURE;
            case FIREWALL:
            case IDS_IPS:
                return Asset.AssetCategory.SECURITY_DEVICE;
            case SERVER:
            case DATABASE:
            case HISTORIAN:
                return Asset.AssetCategory.DATA_STORAGE;
            case WORKSTATION:
                return Asset.AssetCategory.ENDPOINT;
            case SENSOR:
            case ACTUATOR:
                return Asset.AssetCategory.FIELD_DEVICE;
            default:
                return Asset.AssetCategory.OTHER;
        }
    }

    /**
     * Backfill / repair the Purdue level on a pre-existing asset when the
     * stored level doesn't match what the IP subnet says it should be.
     *
     * <p>This exists because earlier ingest runs (before
     * {@link #inferPurdueLevel(String, String)} landed) wrote {@code LEVEL_3}
     * for every auto-detected host - the dissector hands us {@code "Live"}
     * as the level string, and {@link #mapToPurdueLevel(String)}'s null/unknown
     * branch defaults to LEVEL_3. As a result, hosts on the
     * {@code 10.10.1.0/24} HMI subnet got persisted as LEVEL_3 instead of
     * LEVEL_2, the {@code dpi.unauthorized_write} rule sees no zone delta,
     * and demo scenarios stay silent.
     *
     * <p>Rather than force the user to delete the row from the UI (the
     * Asset list has no delete button on every screen), we opportunistically
     * upgrade it on the next pcap upload. The IP-subnet heuristic is
     * authoritative when it applies; otherwise the protocol+port+role signal
     * ({@link #runIpIcsLevel}) rescues a host still stuck at the LEVEL_3
     * placeholder by reclassifying it from what it speaks on the wire. An
     * already-specific level (L0/L1/L2) is never overridden by the weaker
     * role signal, and dissector-supplied real levels are still respected.
     */
    private void upgradePurdueLevelIfMisaligned(String ipAddress) {
        Asset.PurdueLevel subnetTarget = levelFromIpSubnet(ipAddress);
        Integer roleLvl = runIpIcsLevel.get(ipAddress);

        try {
            assetService.getAssetByIpAddress(ipAddress).ifPresent(dto -> {
                Asset.PurdueLevel current = dto.getPurdueLevel();
                // The lab-subnet convention is authoritative when it applies.
                // Otherwise, only use the protocol+port+role signal to RESCUE an
                // asset that is sitting at the LEVEL_3 placeholder/default (or has
                // no level): an OT host that was first seen on a TCP handshake or
                // an odd port got dumped into Enterprise. We never override an
                // already-specific level (L0/L1/L2) with the weaker role signal.
                Asset.PurdueLevel target = subnetTarget;
                if (target == null && roleLvl != null
                        && (current == null || current == Asset.PurdueLevel.LEVEL_3)) {
                    target = levelEnum(roleLvl);
                }
                // Industrial DMZ bridge wins (except over a field controller),
                // and also stamps the DMZ location hint so the node joins the
                // DMZ zone in the topology.
                boolean dmz = runDmzBridgeIps.contains(ipAddress)
                        && current != Asset.PurdueLevel.LEVEL_0
                        && current != Asset.PurdueLevel.LEVEL_1;
                if (dmz) target = Asset.PurdueLevel.LEVEL_4;
                if (target == null) return;    // no better signal - leave it alone
                boolean levelChange = current != target;
                boolean locationChange = dmz
                        && (dto.getLocation() == null || dto.getLocation().isBlank());
                if (!levelChange && !locationChange) return; // already correct
                logger.info("Upgrading Purdue level for asset {} ({}): {} -> {}{}",
                        dto.getId(), ipAddress, current, target, dmz ? " [DMZ bridge]" : "");
                dto.setPurdueLevel(target);
                if (locationChange) {
                    dto.setLocation(DMZ_LOCATION_HINT);
                }
                // Keep tags consistent so downstream consumers (filters,
                // reports) don't see a stale `level_3` tag on an L2 asset.
                if (dto.getTags() != null) {
                    List<String> tags = new ArrayList<>(dto.getTags());
                    if (current != null) {
                        tags.removeIf(t -> t != null && t.equalsIgnoreCase(current.name()));
                    }
                    String newTag = target.name().toLowerCase();
                    if (tags.stream().noneMatch(t -> t != null && t.equalsIgnoreCase(newTag))) {
                        tags.add(newTag);
                    }
                    dto.setTags(tags);
                }
                assetService.updateAsset(dto.getId(), dto);
            });
        } catch (Exception e) {
            logger.warn("Failed to upgrade Purdue level for {}: {}", ipAddress, e.getMessage());
        }
    }

    /**
     * Infer Purdue level for an auto-detected asset. Uses the dissector's
     * level string when it is explicit (e.g. "LEVEL_1"), and falls back to
     * an IP-subnet heuristic that matches the OTShield demo lab layout.
     *
     * <p>The fallback is critical: the live-capture and most pcap code paths
     * currently stamp a placeholder like "Live" on every packet, which means
     * {@link #mapToPurdueLevel(String)} would bucket every host into LEVEL_3,
     * silencing any rule that depends on Purdue deltas (notably
     * {@code dpi.unauthorized_write}).
     *
     * <p>Subnet map (align with demo docs and seed data):
     * <ul>
     *   <li>{@code 10.10.0.0/24} - field devices (L0)</li>
     *   <li>{@code 10.10.1.0/24} - HMIs / area SCADA (L2)</li>
     *   <li>{@code 10.10.2.0/24} - PLCs / controllers (L1)</li>
     *   <li>{@code 10.20.0.0/24} - engineering workstations (L3)</li>
     *   <li>{@code 10.30.0.0/24} - DMZ / jump hosts (L4)</li>
     *   <li>{@code 10.40.0.0/24} - enterprise IT (L5)</li>
     * </ul>
     */
    private Asset.PurdueLevel inferPurdueLevel(String level, String ipAddress) {
        // Trust an explicit level string from the dissector if it actually
        // parses to a real enum value (i.e. it wasn't the "Live" placeholder).
        if (level != null) {
            String norm = level.trim().toUpperCase();
            if (norm.startsWith("LEVEL") || norm.equals("DMZ") || norm.equals("ENTERPRISE")) {
                return mapToPurdueLevel(level);
            }
            // Also parse the "L0/L1/L2/L3 (...)" zone-label format that the asset
            // DESCRIPTION uses, so the stored Purdue level matches the description
            // instead of falling through to the LEVEL_3 default (which produced
            // "purdueLevel LEVEL_3 but description says L1 (Control)" mismatches).
            if (norm.startsWith("L0")) return Asset.PurdueLevel.LEVEL_0;
            if (norm.startsWith("L1")) return Asset.PurdueLevel.LEVEL_1;
            if (norm.startsWith("L2")) return Asset.PurdueLevel.LEVEL_2;
            if (norm.startsWith("L3")) return Asset.PurdueLevel.LEVEL_3;
        }
        // Fall back to the lab's IP-subnet heuristic (authoritative for the demo lab).
        Asset.PurdueLevel fromIp = levelFromIpSubnet(ipAddress);
        if (fromIp != null) return fromIp;
        // Protocol + port + role: a device that speaks an industrial protocol is an
        // OT host, not Enterprise - classify it by what it does on the wire instead
        // of letting it default to LEVEL_3. (Pure IT hosts never appear here.)
        Integer roleLvl = runIpIcsLevel.get(ipAddress);
        if (roleLvl != null) return levelEnum(roleLvl);
        // Final fallback: existing behaviour (LEVEL_3).
        return mapToPurdueLevel(level);
    }

    /**
     * Map an IPv4 address to a Purdue level using the lab subnet convention.
     * Returns null if the address does not match any known range - callers
     * should fall back to a sensible default in that case.
     */
    private Asset.PurdueLevel levelFromIpSubnet(String ipAddress) {
        if (ipAddress == null) return null;
        // Quick octet parse; avoid regex overhead for the common case.
        String[] parts = ipAddress.split("\\.");
        if (parts.length != 4) return null;
        int a, b, c;
        try {
            a = Integer.parseInt(parts[0]);
            b = Integer.parseInt(parts[1]);
            c = Integer.parseInt(parts[2]);
        } catch (NumberFormatException e) {
            return null;
        }
        if (a == 10 && b == 10) {
            switch (c) {
                case 0: return Asset.PurdueLevel.LEVEL_0;  // field devices
                case 1: return Asset.PurdueLevel.LEVEL_2;  // HMI / area SCADA
                case 2: return Asset.PurdueLevel.LEVEL_1;  // PLCs
                default: return Asset.PurdueLevel.LEVEL_1; // other OT hosts → controller default
            }
        }
        if (a == 10 && b == 20) return Asset.PurdueLevel.LEVEL_3; // engineering workstations
        if (a == 10 && b == 30) return Asset.PurdueLevel.LEVEL_4; // DMZ
        if (a == 10 && b == 40) return Asset.PurdueLevel.LEVEL_5; // enterprise
        return null;
    }

    /**
     * Map level string to Purdue level enum
     */
    private Asset.PurdueLevel mapToPurdueLevel(String level) {
        if (level == null) {
            return Asset.PurdueLevel.LEVEL_3; // Default to Level 3
        }
        
        switch (level.toUpperCase()) {
            case "LEVEL 0":
            case "LEVEL_0":
                return Asset.PurdueLevel.LEVEL_0;
            case "LEVEL 1":
            case "LEVEL_1":
                return Asset.PurdueLevel.LEVEL_1;
            case "LEVEL 2":
            case "LEVEL_2":
                return Asset.PurdueLevel.LEVEL_2;
            case "LEVEL 3":
            case "LEVEL_3":
                return Asset.PurdueLevel.LEVEL_3;
            case "LEVEL 4":
            case "LEVEL_4":
            case "DMZ":
                return Asset.PurdueLevel.LEVEL_4;
            case "LEVEL 5":
            case "LEVEL_5":
            case "ENTERPRISE":
                return Asset.PurdueLevel.LEVEL_5;
            default:
                return Asset.PurdueLevel.LEVEL_3;
        }
    }

    /**
     * Determine criticality level based on Purdue level and asset type
     */
    private Asset.CriticalityLevel determineCriticalityLevel(Asset.PurdueLevel purdueLevel, Asset.AssetType assetType) {
        // Critical assets: Level 0-1 control systems
        if (purdueLevel == Asset.PurdueLevel.LEVEL_0 || purdueLevel == Asset.PurdueLevel.LEVEL_1) {
            if (assetType == Asset.AssetType.PLC || assetType == Asset.AssetType.HMI || 
                assetType == Asset.AssetType.SCADA || assetType == Asset.AssetType.RTU) {
                return Asset.CriticalityLevel.CRITICAL;
            }
        }
        
        // High criticality: Level 2 supervisory systems, security devices
        if (purdueLevel == Asset.PurdueLevel.LEVEL_2 || 
            assetType == Asset.AssetType.FIREWALL || assetType == Asset.AssetType.IDS_IPS) {
            return Asset.CriticalityLevel.HIGH;
        }
        
        // Medium criticality: Level 3 business systems, servers
        if (purdueLevel == Asset.PurdueLevel.LEVEL_3 || assetType == Asset.AssetType.SERVER) {
            return Asset.CriticalityLevel.MEDIUM;
        }
        
        // Low criticality: Level 4-5, workstations
        if (purdueLevel == Asset.PurdueLevel.LEVEL_4 || purdueLevel == Asset.PurdueLevel.LEVEL_5 ||
            assetType == Asset.AssetType.WORKSTATION) {
            return Asset.CriticalityLevel.LOW;
        }
        
        return Asset.CriticalityLevel.MEDIUM;
    }

    /**
     * Calculate risk score based on criticality and other factors
     */
    private int calculateRiskScore(Asset.CriticalityLevel criticalityLevel, Asset.AssetType assetType, Asset.PurdueLevel purdueLevel) {
        int baseScore = 0;
        
        // Base score from criticality
        switch (criticalityLevel) {
            case CRITICAL:
                baseScore = 90;
                break;
            case HIGH:
                baseScore = 70;
                break;
            case MEDIUM:
                baseScore = 50;
                break;
            case LOW:
                baseScore = 30;
                break;
            case MINIMAL:
                baseScore = 10;
                break;
        }
        
        // Adjustments based on asset type
        if (assetType == Asset.AssetType.FIREWALL || assetType == Asset.AssetType.IDS_IPS) {
            baseScore += 10; // Security devices get higher risk
        }
        
        if (assetType == Asset.AssetType.WORKSTATION) {
            baseScore -= 10; // Workstations get lower risk
        }
        
        // Adjustments based on Purdue level
        if (purdueLevel == Asset.PurdueLevel.LEVEL_0) {
            baseScore += 15; // Process level gets highest risk
        }
        
        return Math.min(100, Math.max(0, baseScore));
    }

    /**
     * Check if IP address is private
     */
    private boolean isPrivateIp(String ipAddress) {
        if (ipAddress == null) return false;
        
        String[] parts = ipAddress.split("\\.");
        if (parts.length != 4) return false;
        
        try {
            int first = Integer.parseInt(parts[0]);
            int second = Integer.parseInt(parts[1]);
            
            // Private IP ranges
            return (first == 10) || 
                   (first == 172 && second >= 16 && second <= 31) || 
                   (first == 192 && second == 168);
        } catch (NumberFormatException e) {
            return false;
        }
    }

    /**
     * Check if this is a valid internal asset worth tracking
     */
    private boolean isValidInternalAsset(String ipAddress, String manufacturer, String model) {
        // Always track assets with known manufacturers
        if (manufacturer != null && !manufacturer.equals("Unknown")) {
            return true;
        }
        
        // Always track assets with known models
        if (model != null && !model.equals("Unknown")) {
            return true;
        }
        
        // Track assets in common industrial IP ranges
        String[] parts = ipAddress.split("\\.");
        if (parts.length == 4) {
            try {
                int first = Integer.parseInt(parts[0]);
                int second = Integer.parseInt(parts[1]);
                
                // Common industrial network ranges
                return (first == 192 && second == 168) || // Common industrial networks
                       (first == 10 && second >= 0 && second <= 255); // Large industrial networks
            } catch (NumberFormatException e) {
                return false;
            }
        }
        
        return false;
    }

    /**
     * Clear detected assets tracking (useful for new analysis sessions)
     */
    public void clearDetectedAssetsTracking() {
        detectedIpAddresses.clear();
        detectedMacAddresses.clear();
        detectedHostnames.clear();
        logger.info("Cleared detected assets tracking");
    }

    /**
     * Parse a MODBUS Read Device Identification response (Function 43 / MEI type
     * 0x0E) out of a MODBUS/TCP application payload and return
     * [vendorName, model] (either may be null). Returns null when the payload is
     * not such a response. Object ids: 0x00 VendorName, 0x01 ProductCode,
     * 0x02 MajorMinorRevision, 0x04 ProductName, 0x05 ModelName. This is the real
     * device identity, straight from the device - no guessing.
     */
    private static String[] parseModbusDeviceId(byte[] p) {
        try {
            // MBAP(7) + FC(1) + MEI(1) + ReadDeviceIdCode(1) + Conformity(1)
            // + MoreFollows(1) + NextObjectId(1) + NumberOfObjects(1) = 15 min.
            if (p == null || p.length < 15) return null;
            if ((p[7] & 0xFF) != 0x2B || (p[8] & 0xFF) != 0x0E) return null;
            int numObjects = p[13] & 0xFF;
            if (numObjects <= 0) return null; // a request carries no objects
            Map<Integer, String> objs = new HashMap<>();
            int idx = 14;
            for (int n = 0; n < numObjects && idx + 2 <= p.length; n++) {
                int objId = p[idx] & 0xFF;
                int len = p[idx + 1] & 0xFF;
                idx += 2;
                if (idx + len > p.length) break;
                objs.put(objId, new String(p, idx, len, StandardCharsets.US_ASCII).trim());
                idx += len;
            }
            String vendor = objs.get(0x00);
            String model = objs.containsKey(0x05) ? objs.get(0x05)
                         : objs.containsKey(0x04) ? objs.get(0x04)
                         : objs.get(0x01);
            vendor = (vendor == null || vendor.isEmpty()) ? null : vendor;
            model = (model == null || model.isEmpty()) ? null : model;
            if (vendor == null && model == null) return null;
            return new String[]{ vendor, model };
        } catch (Exception e) {
            return null;
        }
    }

    /** True if the string names an industrial protocol (not a transport like TCP/UDP). */
    private static boolean isIcsProtocol(String p) {
        if (p == null) return false;
        switch (p.toUpperCase()) {
            case "MODBUS": case "S7": case "S7COMM": case "DNP3": case "ENIP":
            case "ETHERNET_IP": case "ETHERNETIP": case "ETHERNET/IP":
            case "IEC104": case "IEC-104": case "IEC 104":
            case "BACNET": case "OPC_UA": case "OPCUA": case "OPC UA":
            case "PROFINET": case "CIP": case "MMS":
                return true;
            default:
                return false;
        }
    }
} 