package com.safetech.otshield.controller;

import com.safetech.otshield.dto.threatintel.*;
import com.safetech.otshield.service.threatintel.ThreatIntelService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/threat-intel")
@CrossOrigin(origins = {"http://localhost:3000", "http://127.0.0.1:3000"})
public class ThreatIntelController {

    private final ThreatIntelService service;
    private final com.safetech.otshield.service.IpAnonymityService ipAnonymityService;
    private final com.safetech.otshield.service.intel.AptOverlapService aptOverlapService;

    public ThreatIntelController(ThreatIntelService service,
                                 com.safetech.otshield.service.IpAnonymityService ipAnonymityService,
                                 com.safetech.otshield.service.intel.AptOverlapService aptOverlapService) {
        this.service = service;
        this.ipAnonymityService = ipAnonymityService;
        this.aptOverlapService = aptOverlapService;
    }

    /** IP-intel feed status (ASN DB loaded? Tor node count?). */
    @GetMapping("/ip-intel/status")
    public ResponseEntity<Map<String, Object>> ipIntelStatus() {
        return ResponseEntity.ok(ipAnonymityService.status());
    }

    /** Classify a single IP's connection nature (Tor / hosting / VPN vs residential). */
    @GetMapping("/ip-intel/classify")
    public ResponseEntity<Map<String, Object>> classifyIp(@RequestParam String ip) {
        return ResponseEntity.ok(ipAnonymityService.classify(ip).toMap());
    }

    /**
     * Classify many IPs in ONE round trip. The Attack Intelligence page needs the
     * connection nature of all ~15 top attackers at once; firing a per-IP GET for
     * each stalled behind the browser's 6-connection limit over the high-latency
     * link (~15 calls → several serial waves). Returns an ip -> classification map.
     */
    @PostMapping("/ip-intel/classify-batch")
    public ResponseEntity<Map<String, Object>> classifyIps(@RequestBody List<String> ips) {
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        if (ips != null) {
            ips.stream()
               .filter(ip -> ip != null && !ip.isBlank())
               .distinct()
               .limit(100)
               .forEach(ip -> out.put(ip, ipAnonymityService.classify(ip).toMap()));
        }
        return ResponseEntity.ok(out);
    }

    /** Paginated attacker roll-up (default 50/page) so the client never pulls all
     *  ~3k rows at once. Filters (country/asn/minScore) still apply to the full set
     *  before paging. */
    @GetMapping("/attackers")
    public ResponseEntity<AttackerPageDTO> list(
            @RequestParam(required = false) String country,
            @RequestParam(required = false) String asn,
            @RequestParam(required = false) Integer minScore,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size) {
        return ResponseEntity.ok(service.listAttackersPage(country, asn, minScore, page, size));
    }

    /** Fleet-wide attacker aggregates + country options for the hero/filters,
     *  so those no longer need the full attacker list on the client. */
    @GetMapping("/attackers/stats")
    public ResponseEntity<AttackerIntelStatsDTO> attackerStats() {
        return ResponseEntity.ok(service.attackerStats());
    }

    @GetMapping("/attackers/{ip}")
    public ResponseEntity<AttackerIntelDetailDTO> detail(@PathVariable String ip) {
        AttackerIntelDetailDTO d = service.getAttackerDetail(ip);
        return d == null ? ResponseEntity.notFound().build() : ResponseEntity.ok(d);
    }

    /**
     * Candidate APT / threat-group TTP overlap for one attacker IP.
     * TTP-similarity only (ATT&CK for ICS technique overlap), NOT attribution:
     * returns closest catalog groups with an explicit confidence + caveat, or a
     * NO_OVERLAP / INSUFFICIENT_DATA verdict for the common commodity-scanning case.
     */
    @GetMapping("/attackers/{ip}/apt-overlap")
    public ResponseEntity<Map<String, Object>> aptOverlap(@PathVariable String ip) {
        return ResponseEntity.ok(aptOverlapService.overlapForIp(ip));
    }

    @GetMapping("/ttp-matrix")
    public ResponseEntity<TtpMatrixDTO> matrix() {
        return ResponseEntity.ok(service.getEmptyMatrix());
    }

    @GetMapping("/campaigns")
    public ResponseEntity<List<CampaignClusterDTO>> campaigns() {
        return ResponseEntity.ok(service.listCampaigns());
    }

    @PostMapping("/export")
    public ResponseEntity<IocExportResultDTO> export(@RequestBody IocExportRequest req) {
        return ResponseEntity.ok(service.export(req));
    }

    @PostMapping("/push")
    public ResponseEntity<IntelPushResultDTO> push(@RequestBody IntelPushRequest req) {
        return ResponseEntity.ok(service.push(req));
    }

    // ---- First-party OT threat-intel feed (outbound intel production) ----

    /** Headline metrics for the produced OT intel feed. */
    @GetMapping("/feed/summary")
    public ResponseEntity<Map<String, Object>> feedSummary() {
        return ResponseEntity.ok(service.feedSummary());
    }

    /** Live STIX 2.1 bundle of all first-party OT IOCs (subscribe by polling this). */
    @GetMapping("/feed")
    public ResponseEntity<Map<String, Object>> feed() {
        return ResponseEntity.ok(service.buildStixFeed());
    }

    @GetMapping("/health")
    public ResponseEntity<Map<String, Object>> health() {
        return ResponseEntity.ok(Map.of("status", "UP", "component", "threat-intel"));
    }
}
