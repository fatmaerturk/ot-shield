package com.safetech.otshield.config;

import com.safetech.otshield.controller.AlertsController;
import com.safetech.otshield.service.HoneypotLogService;
import com.safetech.otshield.service.IEC62443ComplianceService;
import com.safetech.otshield.service.NIS2ComplianceService;
import com.safetech.otshield.service.TTPAnalysisService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Warms the dashboard caches the moment the app is ready, instead of waiting
 * for each cache's {@code @Scheduled} sweep (initial delays of 20-45s, all
 * queued on Spring's single scheduler thread behind ~17 other tasks).
 *
 * <p>Measured before: the first Executive Overview load after a restart took
 * 3.5-6.5s (TTP 2-4.4s, NIS2 0.3-0.75s, honeypot stats 0.4-1.2s, ...) and a
 * first 30-day pick 1.3-2.2s, until the sweeps had run. Here the same refresh
 * methods run once, in parallel, on a small dedicated pool, so the caches are
 * warm a few seconds after startup. The periodic sweeps are unchanged and keep
 * them warm afterwards. Timing only - no computed figure changes.
 */
@Component
@Slf4j
public class StartupCacheWarmer {

    private final ObjectProvider<TTPAnalysisService> ttp;
    private final NIS2ComplianceService nis2;
    private final IEC62443ComplianceService iec62443;
    private final HoneypotLogService honeypot;
    private final AlertsController alerts;
    private final com.safetech.otshield.service.ConpotService conpot;
    private final com.safetech.otshield.service.threatintel.ThreatIntelService threatIntel;
    private final com.safetech.otshield.controller.PcapController pcap;
    private final com.safetech.otshield.service.decoy.DecoyService decoy;

    private final com.safetech.otshield.controller.DecoyController decoyController;

    public StartupCacheWarmer(com.safetech.otshield.controller.DecoyController decoyController,
                              com.safetech.otshield.service.decoy.DecoyService decoy,ObjectProvider<TTPAnalysisService> ttp,
                              NIS2ComplianceService nis2,
                              IEC62443ComplianceService iec62443,
                              HoneypotLogService honeypot,
                              AlertsController alerts,
                              com.safetech.otshield.service.ConpotService conpot,
                              com.safetech.otshield.service.threatintel.ThreatIntelService threatIntel,
                              com.safetech.otshield.controller.PcapController pcap) {
        this.ttp = ttp;
        this.nis2 = nis2;
        this.iec62443 = iec62443;
        this.honeypot = honeypot;
        this.alerts = alerts;
        this.conpot = conpot;
        this.threatIntel = threatIntel;
        this.pcap = pcap;
        this.decoy = decoy;
        this.decoyController = decoyController;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void warmOnStartup() {
        Map<String, Runnable> jobs = new LinkedHashMap<>();
        TTPAnalysisService t = ttp.getIfAvailable();
        if (t != null) jobs.put("ttp", t::scheduledRefresh);
        jobs.put("honeypotStats", honeypot::refreshStatsCache);
        jobs.put("nis2Posture", nis2::refreshPostureCache);
        jobs.put("iec62443Posture", iec62443::refreshPostureCache);
        jobs.put("alertStats", alerts::refreshStatsCache);
        // First-call-only costs found by the API timing log (2026-12-15):
        jobs.put("honeypotStatsAllTime", () -> honeypot.getStats(null));          // 1789ms
        jobs.put("conpotStatistics", conpot::getStatistics);                      // 1434ms
        // The attacker roll-up is built on DecoyService's attacker fabric, so load
        // that first - otherwise the warm-up caches an empty list (seen: "2ms").
        jobs.put("threatIntelAttackers", () -> {                                  // 824ms
            decoy.refreshLiveEngagements();
            threatIntel.refreshAttackersCache();
            threatIntel.refreshCampaignsCache();   // every attacker detail reads it
        });
        jobs.put("pcapInterfaces", pcap::getNetworkInterfaces);                   // 733ms
        // Decoy page: attack-path graph (449ms) + the shared probe snapshot that
        // recommendations / segment-plan / asset-coverage read (200-260ms each).
        jobs.put("decoyPage", () -> {
            decoyController.attackPaths();
            decoyController.recommendations();
        });

        AtomicInteger n = new AtomicInteger();
        // At most 4 in parallel so warm-up never holds more than 4 of the 10
        // pooled DB connections while the first user requests arrive.
        ExecutorService pool = Executors.newFixedThreadPool(Math.min(4, jobs.size()), r -> {
            Thread th = new Thread(r, "cache-warmup-" + n.incrementAndGet());
            th.setDaemon(true);
            return th;
        });
        long start = System.nanoTime();
        AtomicInteger remaining = new AtomicInteger(jobs.size());
        jobs.forEach((name, job) -> pool.execute(() -> {
            long s = System.nanoTime();
            try {
                job.run();
                log.info("Startup cache warm-up: {} ready in {}ms", name, (System.nanoTime() - s) / 1_000_000);
            } catch (Exception e) {
                log.warn("Startup cache warm-up: {} failed ({}); its scheduled sweep will retry", name, e.getMessage());
            } finally {
                if (remaining.decrementAndGet() == 0) {
                    log.info("Startup cache warm-up: all {} caches warm in {}ms", jobs.size(),
                            (System.nanoTime() - start) / 1_000_000);
                }
            }
        }));
        pool.shutdown();   // threads exit once the jobs finish
    }
}
