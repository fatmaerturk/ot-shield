package com.safetech.otshield.controller;

import com.safetech.otshield.service.AssetService;
import com.safetech.otshield.service.HoneypotLogService;
import com.safetech.otshield.service.IEC62443ComplianceService;
import com.safetech.otshield.service.NIS2ComplianceService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Single aggregate feed for the Executive Overview dashboard.
 *
 * The page used to fire nine parallel XHRs on each load and 60s poll. The site
 * is served over HTTP/2, so those nine already multiplex onto one connection
 * and this does NOT cut the per-request network round-trip. What it does: it
 * collapses nine server-side request dispatches (JWT filter + handler + DB
 * connection checkout, times nine) into one, and lets the frontend issue a
 * single fetch. Every value below is the EXACT payload its standalone endpoint
 * returns, placed under a named key, so the dashboard maps the response 1:1
 * with no shape changes. The individual endpoints stay in place for the other
 * pages that use them and as a fallback.
 *
 * Each data source is fetched through {@link #safe} so that one failing source
 * yields null for its key instead of blanking the whole dashboard - the same
 * resilience the old frontend got from a per-call Promise.allSettled.
 */
@RestController
@RequestMapping("/api/executive")
public class ExecutiveController {

    private final HoneypotLogService honeypotLogService;
    private final AssetService assetService;
    private final NIS2ComplianceService nis2Service;
    private final IEC62443ComplianceService iec62443Service;
    private final AlertsController alertsController;

    // Optional: the TTP/MITRE analysis service only exists when the AI stack is
    // wired in. Mirror HoneypotController's required=false field injection so a
    // missing bean degrades to a null ttpMitre rather than failing startup.
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.safetech.otshield.service.TTPAnalysisService ttpAnalysisService;

    public ExecutiveController(HoneypotLogService honeypotLogService,
                               AssetService assetService,
                               NIS2ComplianceService nis2Service,
                               IEC62443ComplianceService iec62443Service,
                               AlertsController alertsController) {
        this.honeypotLogService = honeypotLogService;
        this.assetService = assetService;
        this.nis2Service = nis2Service;
        this.iec62443Service = iec62443Service;
        this.alertsController = alertsController;
    }

    @GetMapping("/summary")
    public ResponseEntity<Map<String, Object>> getSummary(
            @RequestParam(value = "days", required = false) Integer days) {
        Map<String, Object> out = new LinkedHashMap<>();
        // Per-section timings (ms), emitted as a Server-Timing header (visible in
        // the browser's Network > Timing tab) and one log line, so a slow load
        // can be attributed to a section instead of guessed at.
        Map<String, Long> timings = new LinkedHashMap<>();
        long t0 = System.nanoTime();
        out.put("honeypotStats", safe("honeypotStats", timings, () -> honeypotLogService.getStatsSummary(days)));
        // Alert stats + recent reuse AlertsController's own (cached) handlers so
        // the aggregate serves the exact same, already-warm payloads.
        out.put("alertStats", safe("alertStats", timings, () -> alertsController.getAlertStatistics().getBody()));
        out.put("recentAlerts", safe("recentAlerts", timings, () -> alertsController.getRecentAlerts().getBody()));
        out.put("assetOverview", safe("assetOverview", timings, assetService::getExecutiveOverview));
        out.put("highRiskAssets", safe("highRiskAssets", timings, assetService::getHighRiskAssets));
        out.put("ttpMitre", safe("ttpMitre", timings, () -> ttpAnalysisService == null ? null : ttpAnalysisService.getMitreTacticsOnly()));
        out.put("recentLogs", safe("recentLogs", timings, () -> honeypotLogService.getRecentLogs(20)));
        out.put("nis2Posture", safe("nis2Posture", timings, nis2Service::getPosture));
        out.put("iec62443Posture", safe("iec62443Posture", timings, iec62443Service::buildPosture));
        long total = (System.nanoTime() - t0) / 1_000_000;

        StringBuilder header = new StringBuilder();
        timings.forEach((k, v) -> header.append(k).append(";dur=").append(v).append(", "));
        header.append("total;dur=").append(total);
        log.info("Executive summary (days={}): total={}ms {}", days, total, timings);
        return ResponseEntity.ok().header("Server-Timing", header.toString()).body(out);
    }

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(ExecutiveController.class);

    @FunctionalInterface
    private interface Source {
        Object get() throws Exception;
    }

    /** Fetch one data source (timed), swallowing its failure so it cannot blank the rest. */
    private Object safe(String name, Map<String, Long> timings, Source source) {
        long s = System.nanoTime();
        try {
            return source.get();
        } catch (Exception e) {
            return null;
        } finally {
            timings.put(name, (System.nanoTime() - s) / 1_000_000);
        }
    }
}
