package com.safetech.otshield.service.alerting;

import com.safetech.otshield.model.AppSetting;
import com.safetech.otshield.repository.AppSettingRepository;
import com.safetech.otshield.service.HoneypotLogService;
import com.safetech.otshield.service.NIS2ComplianceService;
import com.safetech.otshield.service.compliance.Nis2PdfReportService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Scheduled security digest.
 *
 * <p>Composes a periodic summary (daily or weekly) from OTShield's OWN telemetry -
 * honeypot attack stats and the NIS2 compliance posture - and emails it to the
 * recipients already configured for alerting, reusing {@link AlertDispatchService}'s
 * SMTP mailer. It is the "push" counterpart to the dashboard: the figures match what
 * the SOC sees on screen.
 *
 * <p>Honesty constraints, same as the rest of the alerting stack:
 * <ul>
 *   <li>Every number is read live from the real services. Nothing is simulated;
 *       fields are shown as 0 / n/a when there is genuinely no data.</li>
 *   <li>A digest is recorded as sent only after the SMTP send actually succeeds
 *       (the watermark {@code digest.last.sent} advances only on success), so a
 *       failed send is retried on the next tick rather than silently skipped.</li>
 *   <li>SMTP credentials live in {@code app_settings} via AlertDispatchService; this
 *       service stores only the schedule (enabled / cadence / hour / watermark).</li>
 * </ul>
 */
@Service
public class DigestReportService {

    private static final Logger log = LoggerFactory.getLogger(DigestReportService.class);

    private static final String K_ENABLED = "digest.enabled";
    private static final String K_CADENCE = "digest.cadence";   // DAILY | WEEKLY
    private static final String K_HOUR = "digest.hour";         // 0-23 server-local
    private static final String K_LAST_SENT = "digest.last.sent"; // ISO LocalDate, internal
    private static final String K_ATTACH_PDF = "digest.attach.nis2pdf"; // attach NIS2 PDF (default on)

    private static final int DEFAULT_HOUR = 8;

    private final AppSettingRepository settingsRepo;
    private final AlertDispatchService dispatch;
    private final HoneypotLogService honeypotLogService;
    private final NIS2ComplianceService nis2;
    private final Nis2PdfReportService pdfReport;

    public DigestReportService(AppSettingRepository settingsRepo,
                               AlertDispatchService dispatch,
                               HoneypotLogService honeypotLogService,
                               NIS2ComplianceService nis2,
                               Nis2PdfReportService pdfReport) {
        this.settingsRepo = settingsRepo;
        this.dispatch = dispatch;
        this.honeypotLogService = honeypotLogService;
        this.nis2 = nis2;
        this.pdfReport = pdfReport;
    }

    // ----------------------------------------------------------------- schedule

    /** Checks roughly every 10 minutes whether a digest is due, so it can fire
     *  close to the configured hour without a cron expression. Cheap no-op when
     *  disabled or not yet due. */
    @Scheduled(fixedDelay = 600_000, initialDelay = 120_000)
    public void maybeSendScheduled() {
        try {
            if (!isEnabled()) return;
            if (!dispatch.isSmtpConfigured()) return;
            if (LocalTime.now().getHour() < configuredHour()) return;

            LocalDate today = LocalDate.now();
            LocalDate last = lastSent();
            if (!isDue(last, today, cadence())) return;

            String err = sendNow(cadence());
            if (err == null) {
                putSetting(K_LAST_SENT, today.toString());
                log.info("Security digest ({}) sent", cadence());
            } else {
                log.warn("Security digest send failed, will retry next tick: {}", err);
            }
        } catch (Exception e) {
            log.warn("Digest scheduler error: {}", e.getMessage());
        }
    }

    private boolean isDue(LocalDate last, LocalDate today, String cadence) {
        if (last == null) return true;
        if ("WEEKLY".equals(cadence)) {
            return !last.isAfter(today.minusDays(7)); // at least 7 days since last
        }
        return last.isBefore(today); // daily: not yet sent today
    }

    // ------------------------------------------------------------------- manual

    /** Build and send a digest right now, ignoring the schedule (used by the
     *  "Send digest now" button). Returns null on success or a real error. */
    public String sendNow(String cadenceOverride) {
        String cadence = "WEEKLY".equals(cadenceOverride) ? "WEEKLY" : cadence();
        int days = "WEEKLY".equals(cadence) ? 7 : 1;
        String subject = "[OTShield] " + ("WEEKLY".equals(cadence) ? "Weekly" : "Daily")
                + " security digest - " + LocalDate.now();
        String body = compose(cadence, days);

        // Optionally attach the live NIS2 compliance PDF (same artifact as /report.pdf).
        byte[] pdf = null;
        String pdfName = null;
        if (attachPdf()) {
            try {
                pdf = pdfReport.generate();
                pdfName = "nis2-posture-" + LocalDate.now() + ".pdf";
            } catch (Exception e) {
                // Honest fallback: the text digest still goes out; we just note the
                // PDF could not be produced rather than failing the whole send.
                log.warn("Digest NIS2 PDF generation failed, sending digest without attachment: {}",
                        e.getMessage());
                body = body + "\n(NOTE: the NIS2 PDF attachment could not be generated for this digest.)\n";
            }
        }
        return dispatch.sendStandaloneEmail(subject, body, pdfName, pdf);
    }

    // ------------------------------------------------------------------ compose

    private String compose(String cadence, int days) {
        StringBuilder b = new StringBuilder();
        b.append("OTShield security digest\n");
        b.append("Period: last ").append(days).append(days == 1 ? " day" : " days")
                .append(" (generated ").append(LocalDateTime.now().withNano(0)).append(")\n");
        b.append("====================================================\n\n");

        // --- Attack activity (real honeypot stats) ---
        b.append("ATTACK ACTIVITY\n");
        try {
            Map<String, Object> s = honeypotLogService.getStats(days);
            b.append("  Total attacks:      ").append(asLong(s.get("totalAttacks"))).append('\n');
            b.append("  Unique source IPs:  ").append(asLong(s.get("uniqueIPs"))).append('\n');
            b.append("  Unique sessions:    ").append(asLong(s.get("uniqueSessions"))).append('\n');
            b.append("  Last 24h:           ").append(asLong(s.get("recentAttacks24h"))).append('\n');
            String protos = topProtocols(s.get("attacksByProtocol"), 5);
            b.append("  Top protocols:      ").append(protos.isEmpty() ? "none" : protos).append('\n');
        } catch (Exception e) {
            b.append("  (attack statistics unavailable: ").append(e.getMessage()).append(")\n");
        }
        b.append('\n');

        // --- NIS2 posture (real compliance service) ---
        b.append("NIS2 POSTURE\n");
        try {
            Map<String, Object> p = nis2.getPosture();
            Map<String, Object> score = asMap(p.get("postureScore"));
            Map<String, Object> kpis = asMap(p.get("kpis"));
            b.append("  Posture score:      ").append(asLong(score.get("score"))).append("/100")
                    .append(str(score.get("classification")).isEmpty() ? "" : " (" + str(score.get("classification")) + ")")
                    .append('\n');
            b.append("  Open findings:      ").append(asLong(kpis.get("openFindings")))
                    .append(" (critical: ").append(asLong(kpis.get("criticalFindings"))).append(")\n");
            b.append("  Reportable incidents: ").append(asLong(kpis.get("reportableIncidents")))
                    .append(" (overdue: ").append(asLong(kpis.get("reportableOverdue"))).append(")\n");
        } catch (Exception e) {
            b.append("  (compliance posture unavailable: ").append(e.getMessage()).append(")\n");
        }
        b.append('\n');

        b.append("----------------------------------------------------\n");
        b.append("Automated summary from OTShield's own honeypot telemetry.\n");
        b.append("No figures are simulated; zero means no activity in the window.\n");
        return b.toString();
    }

    // ----------------------------------------------------------------- config IO

    public Map<String, Object> getDigestConfig() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("digestEnabled", isEnabled());
        m.put("digestCadence", cadence());
        m.put("digestHour", configuredHour());
        String last = getSetting(K_LAST_SENT);
        m.put("digestLastSent", last == null ? "" : last);
        m.put("digestSmtpReady", dispatch.isSmtpConfigured());
        m.put("digestAttachPdf", attachPdf());
        return m;
    }

    public void updateDigestConfig(Map<String, Object> body) {
        Object en = body.get("digestEnabled");
        if (en instanceof Boolean b) putSetting(K_ENABLED, b.toString());
        else if (en instanceof String s && (s.equalsIgnoreCase("true") || s.equalsIgnoreCase("false")))
            putSetting(K_ENABLED, s.toLowerCase());

        Object cad = body.get("digestCadence");
        if (cad instanceof String s) {
            String up = s.trim().toUpperCase();
            if ("DAILY".equals(up) || "WEEKLY".equals(up)) putSetting(K_CADENCE, up);
        }

        Object hr = body.get("digestHour");
        if (hr != null) {
            try {
                int h = (hr instanceof Number n) ? n.intValue() : Integer.parseInt(String.valueOf(hr).trim());
                if (h >= 0 && h <= 23) putSetting(K_HOUR, String.valueOf(h));
            } catch (NumberFormatException ignored) {
                // leave current value
            }
        }

        Object att = body.get("digestAttachPdf");
        if (att instanceof Boolean b) putSetting(K_ATTACH_PDF, b.toString());
        else if (att instanceof String s && (s.equalsIgnoreCase("true") || s.equalsIgnoreCase("false")))
            putSetting(K_ATTACH_PDF, s.toLowerCase());
    }

    // -------------------------------------------------------------------- getters

    private boolean isEnabled() {
        return "true".equalsIgnoreCase(getSetting(K_ENABLED));
    }

    /** Whether to attach the NIS2 PDF to the digest. Defaults to ON when unset. */
    private boolean attachPdf() {
        String v = getSetting(K_ATTACH_PDF);
        return v == null || v.isBlank() || "true".equalsIgnoreCase(v);
    }

    private String cadence() {
        String c = getSetting(K_CADENCE);
        return "WEEKLY".equalsIgnoreCase(c) ? "WEEKLY" : "DAILY";
    }

    private int configuredHour() {
        String v = getSetting(K_HOUR);
        if (v == null || v.isBlank()) return DEFAULT_HOUR;
        try {
            int h = Integer.parseInt(v.trim());
            return (h >= 0 && h <= 23) ? h : DEFAULT_HOUR;
        } catch (NumberFormatException e) {
            return DEFAULT_HOUR;
        }
    }

    private LocalDate lastSent() {
        String v = getSetting(K_LAST_SENT);
        if (v == null || v.isBlank()) return null;
        try {
            return LocalDate.parse(v.trim());
        } catch (Exception e) {
            return null;
        }
    }

    // --------------------------------------------------------------- map helpers

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return (o instanceof Map) ? (Map<String, Object>) o : Map.of();
    }

    private static long asLong(Object o) {
        if (o instanceof Number n) return n.longValue();
        if (o instanceof String s) {
            try { return (long) Double.parseDouble(s.trim()); } catch (NumberFormatException e) { return 0L; }
        }
        return 0L;
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o);
    }

    /** Render the top-N protocols from the stats map's attacksByProtocol, whether
     *  it arrives as a Map&lt;proto,count&gt; or a List of {name/protocol,count} maps. */
    @SuppressWarnings("unchecked")
    private static String topProtocols(Object raw, int n) {
        List<Map.Entry<String, Long>> entries = new ArrayList<>();
        if (raw instanceof Map<?, ?> m) {
            for (Map.Entry<?, ?> e : m.entrySet()) {
                entries.add(Map.entry(String.valueOf(e.getKey()), asLong(e.getValue())));
            }
        } else if (raw instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> row) {
                    Object name = row.containsKey("protocol") ? row.get("protocol")
                            : row.containsKey("name") ? row.get("name") : row.get("key");
                    Object cnt = row.containsKey("count") ? row.get("count") : row.get("value");
                    if (name != null) entries.add(Map.entry(String.valueOf(name), asLong(cnt)));
                }
            }
        }
        entries.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(n, entries.size()); i++) {
            if (sb.length() > 0) sb.append(", ");
            sb.append(entries.get(i).getKey()).append(' ').append(entries.get(i).getValue());
        }
        return sb.toString();
    }

    // ------------------------------------------------------------- app_settings

    private String getSetting(String key) {
        return settingsRepo.findById(key).map(AppSetting::getValue).orElse(null);
    }

    private void putSetting(String key, String value) {
        AppSetting row = settingsRepo.findById(key).orElseGet(() -> new AppSetting(key, null));
        row.setValue(value);
        row.setUpdatedAt(LocalDateTime.now());
        settingsRepo.save(row);
    }
}
