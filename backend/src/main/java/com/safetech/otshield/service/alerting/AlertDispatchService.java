package com.safetech.otshield.service.alerting;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.safetech.otshield.model.Alert;
import com.safetech.otshield.model.AlertNotification;
import com.safetech.otshield.mapper.AlertSeverity;
import com.safetech.otshield.model.AppSetting;
import com.safetech.otshield.repository.AlertNotificationRepository;
import com.safetech.otshield.repository.AlertRepository;
import com.safetech.otshield.repository.AppSettingRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Real-time outbound alert notifications.
 *
 * <p>Alerts are already generated from live honeypot interactions by
 * {@code HoneypotLogService} and stored as {@link Alert} rows. Until now nothing
 * pushed them to a human - they only sat in the dashboard. This service polls for
 * NEW alerts at or above a configured severity floor and delivers a compact
 * message to an outbound webhook (Slack / Microsoft Teams / any endpoint that
 * accepts a {@code {"text": ...}} JSON body).
 *
 * <p>Design constraints:
 * <ul>
 *   <li><b>No fabricated delivery.</b> A notification is marked SENT only when the
 *       endpoint actually returned a 2xx; otherwise it is FAILED with the real
 *       error. The delivery log ({@link AlertNotification}) is the honest record.</li>
 *   <li><b>No secrets in git.</b> The webhook URL is runtime configuration stored
 *       in {@code app_settings} (DB), never in source or application.properties. It
 *       is masked whenever read back through the API.</li>
 *   <li><b>No backlog flood.</b> On the very first run the watermark is initialised
 *       to "now", so enabling the feature never blasts the entire alert history -
 *       only alerts raised from that point forward are delivered.</li>
 * </ul>
 */
@Service
public class AlertDispatchService {

    private static final Logger log = LoggerFactory.getLogger(AlertDispatchService.class);

    // Runtime-config keys in app_settings (DB). A Slack/Teams webhook URL is
    // sensitive (anyone holding it can post to the channel), so it lives here,
    // not in git.
    private static final String K_WEBHOOK_URL = "alert.webhook.url";
    private static final String K_WEBHOOK_ENABLED = "alert.webhook.enabled";
    private static final String K_MIN_SEVERITY = "alert.min.severity";
    private static final String K_WATERMARK = "alert.dispatch.watermark";

    // Guard rail: never deliver more than this many in a single sweep, so a burst
    // of honeypot activity can't turn into a notification storm.
    private static final int MAX_PER_RUN = 20;
    private static final AlertSeverity DEFAULT_FLOOR = AlertSeverity.HIGH;
    private static final DateTimeFormatter ISO = DateTimeFormatter.ISO_LOCAL_DATE_TIME;

    private final AlertRepository alertRepo;
    private final AlertNotificationRepository notifRepo;
    private final AppSettingRepository settingsRepo;
    private final ObjectMapper json = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(8))
            .build();

    public AlertDispatchService(AlertRepository alertRepo,
                                AlertNotificationRepository notifRepo,
                                AppSettingRepository settingsRepo) {
        this.alertRepo = alertRepo;
        this.notifRepo = notifRepo;
        this.settingsRepo = settingsRepo;
    }

    // ---- scheduled dispatch ------------------------------------------------

    /** Runs a minute after the honeypot-log alert sweep (initialDelay 45s vs its 30s). */
    @Scheduled(fixedDelay = 60_000L, initialDelay = 45_000L)
    public void dispatchNewAlerts() {
        try {
            if (!isWebhookEnabled()) return;
            String url = rawWebhookUrl();
            if (url == null || url.isBlank()) return;

            LocalDateTime watermark = watermark();
            if (watermark == null) {
                // First ever run with the feature live: start fresh from now so we
                // never dispatch the whole historical backlog of alerts.
                setWatermark(LocalDateTime.now());
                return;
            }

            AlertSeverity floor = minSeverity();
            List<Alert> candidates = new ArrayList<>(alertRepo.findByCreatedAtAfter(watermark));
            candidates.removeIf(a -> a.getCreatedAt() == null
                    || a.getSeverity() == null
                    || !qualifies(a.getSeverity(), floor));
            candidates.sort(Comparator.comparing(Alert::getCreatedAt));

            if (candidates.isEmpty()) return;

            boolean capped = candidates.size() > MAX_PER_RUN;
            List<Alert> toSend = capped ? candidates.subList(0, MAX_PER_RUN) : candidates;

            LocalDateTime newWatermark = watermark;
            int sent = 0, failed = 0;
            for (Alert a : toSend) {
                DeliveryResult r = deliverWebhook(url, buildMessage(a));
                recordNotification(a, maskUrl(url), r);
                if (r.ok) sent++; else failed++;
                if (a.getCreatedAt().isAfter(newWatermark)) newWatermark = a.getCreatedAt();
            }
            // Advance the watermark only over alerts we actually processed, so a
            // delivery outage is retried next sweep rather than silently skipped.
            setWatermark(newWatermark);
            log.info("Alert dispatch: {} sent, {} failed{}", sent, failed,
                    capped ? " (capped at " + MAX_PER_RUN + ", more next sweep)" : "");
        } catch (Exception e) {
            log.warn("Alert dispatch sweep failed: {}", e.toString());
        }
    }

    // ---- public API (controller) ------------------------------------------

    public Map<String, Object> getConfig() {
        String url = rawWebhookUrl();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("webhookEnabled", isWebhookEnabled());
        m.put("webhookConfigured", url != null && !url.isBlank());
        m.put("webhookUrlMasked", maskUrl(url));
        m.put("minSeverity", minSeverity().name());
        List<String> sevs = new ArrayList<>();
        for (AlertSeverity s : AlertSeverity.values()) sevs.add(s.name());
        m.put("availableSeverities", sevs);
        m.put("maxPerSweep", MAX_PER_RUN);
        return m;
    }

    public Map<String, Object> updateConfig(Boolean enabled, String url, String minSeverity) {
        if (enabled != null) putSetting(K_WEBHOOK_ENABLED, Boolean.toString(enabled));
        // Only overwrite the URL when a non-blank value is supplied, so toggling
        // enabled on/off from the UI (which never echoes the real URL back) does
        // not wipe a previously stored endpoint.
        if (url != null && !url.isBlank()) putSetting(K_WEBHOOK_URL, url.trim());
        if (minSeverity != null && !minSeverity.isBlank()) {
            AlertSeverity parsed = parseSeverity(minSeverity);
            if (parsed != null) putSetting(K_MIN_SEVERITY, parsed.name());
        }
        return getConfig();
    }

    /** Sends a clearly-labelled test message to the configured webhook right now. */
    public Map<String, Object> sendTest() {
        Map<String, Object> out = new LinkedHashMap<>();
        String url = rawWebhookUrl();
        if (url == null || url.isBlank()) {
            out.put("ok", false);
            out.put("error", "No webhook URL configured");
            return out;
        }
        String text = "OTShield test alert - if you can read this, outbound alert "
                + "notifications are wired up correctly. No real threat is associated "
                + "with this message.";
        DeliveryResult r = deliverWebhook(url, text);
        out.put("ok", r.ok);
        out.put("statusCode", r.statusCode);
        out.put("target", maskUrl(url));
        if (r.error != null) out.put("error", r.error);
        return out;
    }

    /** Recent delivery attempts (honest log), newest first. */
    public List<Map<String, Object>> recentDeliveries(int limit) {
        int cap = Math.max(1, Math.min(limit, 200));
        List<AlertNotification> all = notifRepo.findByNotificationType(
                AlertNotification.NotificationType.WEBHOOK);
        all.sort(Comparator.comparing(
                AlertNotification::getCreatedAt,
                Comparator.nullsLast(Comparator.reverseOrder())));
        List<Map<String, Object>> out = new ArrayList<>();
        for (AlertNotification n : all) {
            if (out.size() >= cap) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", n.getId());
            m.put("status", n.getStatus() == null ? null : n.getStatus().name());
            m.put("subject", n.getSubject());
            m.put("recipient", n.getRecipient());
            m.put("sentAt", n.getSentAt() == null ? null : n.getSentAt().toString());
            m.put("createdAt", n.getCreatedAt() == null ? null : n.getCreatedAt().toString());
            m.put("errorMessage", n.getErrorMessage());
            out.add(m);
        }
        return out;
    }

    // ---- delivery ----------------------------------------------------------

    private DeliveryResult deliverWebhook(String url, String text) {
        try {
            ObjectNode body = json.createObjectNode();
            body.put("text", text);
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            int sc = resp.statusCode();
            boolean ok = sc >= 200 && sc < 300;
            String err = ok ? null : ("HTTP " + sc + (resp.body() == null || resp.body().isBlank()
                    ? "" : ": " + truncate(resp.body(), 200)));
            return new DeliveryResult(ok, sc, err);
        } catch (Exception e) {
            return new DeliveryResult(false, 0, e.getClass().getSimpleName()
                    + (e.getMessage() == null ? "" : ": " + truncate(e.getMessage(), 200)));
        }
    }

    private void recordNotification(Alert alert, String maskedTarget, DeliveryResult r) {
        try {
            AlertNotification n = AlertNotification.builder()
                    .alert(alert)
                    .notificationType(AlertNotification.NotificationType.WEBHOOK)
                    .recipient(maskedTarget)
                    .subject(alert.getTitle())
                    .message(buildMessage(alert))
                    .status(r.ok ? AlertNotification.NotificationStatus.SENT
                            : AlertNotification.NotificationStatus.FAILED)
                    .sentAt(r.ok ? LocalDateTime.now() : null)
                    .createdAt(LocalDateTime.now())
                    .errorMessage(r.error)
                    .retryCount(0)
                    .maxRetries(3)
                    .build();
            notifRepo.save(n);
        } catch (Exception e) {
            log.warn("Failed to record alert notification: {}", e.toString());
        }
    }

    private String buildMessage(Alert a) {
        StringBuilder sb = new StringBuilder();
        sb.append("OTShield alert [").append(a.getSeverity() == null ? "?" : a.getSeverity().name())
                .append("] ").append(a.getTitle() == null ? "(untitled)" : a.getTitle());
        if (a.getSourceIp() != null && !a.getSourceIp().isBlank()) {
            sb.append("\nSource IP: ").append(a.getSourceIp());
        }
        if (a.getCreatedAt() != null) {
            sb.append("  |  ").append(a.getCreatedAt().format(ISO)).append(" (server time)");
        }
        if (a.getDescription() != null && !a.getDescription().isBlank()) {
            sb.append("\n").append(truncate(a.getDescription(), 300));
        }
        return sb.toString();
    }

    // ---- config helpers ----------------------------------------------------

    private boolean isWebhookEnabled() {
        return "true".equalsIgnoreCase(getSetting(K_WEBHOOK_ENABLED));
    }

    private String rawWebhookUrl() {
        return getSetting(K_WEBHOOK_URL);
    }

    private AlertSeverity minSeverity() {
        AlertSeverity s = parseSeverity(getSetting(K_MIN_SEVERITY));
        return s == null ? DEFAULT_FLOOR : s;
    }

    private LocalDateTime watermark() {
        String v = getSetting(K_WATERMARK);
        if (v == null || v.isBlank()) return null;
        try {
            return LocalDateTime.parse(v, ISO);
        } catch (Exception e) {
            return null;
        }
    }

    private void setWatermark(LocalDateTime ts) {
        putSetting(K_WATERMARK, ts.format(ISO));
    }

    /** A severity qualifies when it is at least as severe as the floor. The enum
     *  is ordered most-severe-first (CRITICAL=0 ... INFO=4), so lower ordinal is
     *  more severe. */
    private static boolean qualifies(AlertSeverity sev, AlertSeverity floor) {
        return sev.ordinal() <= floor.ordinal();
    }

    private static AlertSeverity parseSeverity(String s) {
        if (s == null) return null;
        try {
            return AlertSeverity.valueOf(s.trim().toUpperCase());
        } catch (Exception e) {
            return null;
        }
    }

    private String getSetting(String key) {
        return settingsRepo.findById(key).map(AppSetting::getValue).orElse(null);
    }

    private void putSetting(String key, String value) {
        AppSetting row = settingsRepo.findById(key).orElseGet(() -> new AppSetting(key, null));
        row.setValue(value);
        row.setUpdatedAt(LocalDateTime.now());
        settingsRepo.save(row);
    }

    private static String maskUrl(String url) {
        if (url == null || url.isBlank()) return "";
        int n = url.length();
        if (n <= 16) return "***";
        return url.substring(0, 20) + "..." + url.substring(n - 4);
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }

    private record DeliveryResult(boolean ok, int statusCode, String error) {}
}
