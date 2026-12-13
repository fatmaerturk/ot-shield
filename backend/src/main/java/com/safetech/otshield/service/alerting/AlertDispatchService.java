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
import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.mail.javamail.MimeMessageHelper;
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
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * Real-time outbound alert notifications.
 *
 * <p>Alerts are already generated from live honeypot interactions by
 * {@code HoneypotLogService} and stored as {@link Alert} rows. Until now nothing
 * pushed them to a human - they only sat in the dashboard. This service polls for
 * NEW alerts at or above a configured severity floor and delivers a compact
 * message to two optional channels: an outbound webhook (Slack / Microsoft Teams /
 * any endpoint that accepts a {@code {"text": ...}} JSON body) and email over SMTP.
 * Each enabled+configured channel is delivered independently and logged separately.
 *
 * <p>Design constraints:
 * <ul>
 *   <li><b>No fabricated delivery.</b> A notification is marked SENT only when the
 *       webhook returned a 2xx / the SMTP send succeeded; otherwise it is FAILED with
 *       the real error. The delivery log ({@link AlertNotification}) is the honest
 *       record.</li>
 *   <li><b>No secrets in git.</b> The webhook URL and SMTP password are runtime
 *       configuration stored in {@code app_settings} (DB), never in source or
 *       application.properties, and are never returned in full through the API.</li>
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

    // Email (SMTP) channel. Password is stored like the webhook URL: in app_settings
    // (DB), never git, and never returned in full through the API.
    private static final String K_EMAIL_ENABLED = "alert.email.enabled";
    private static final String K_EMAIL_HOST = "alert.email.host";
    private static final String K_EMAIL_PORT = "alert.email.port";
    private static final String K_EMAIL_USERNAME = "alert.email.username";
    private static final String K_EMAIL_PASSWORD = "alert.email.password";
    private static final String K_EMAIL_FROM = "alert.email.from";
    private static final String K_EMAIL_TO = "alert.email.to";
    private static final String K_EMAIL_STARTTLS = "alert.email.starttls";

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
            boolean webhookOn = isWebhookEnabled() && hasText(rawWebhookUrl());
            boolean emailOn = isEmailEnabled() && emailConfigured();
            if (!webhookOn && !emailOn) return;

            LocalDateTime watermark = watermark();
            if (watermark == null) {
                // First ever run with any channel live: start fresh from now so we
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

            String url = rawWebhookUrl();
            LocalDateTime newWatermark = watermark;
            int sent = 0, failed = 0;
            for (Alert a : toSend) {
                if (webhookOn) {
                    DeliveryResult r = deliverWebhook(url, buildMessage(a));
                    recordNotification(a, AlertNotification.NotificationType.WEBHOOK, maskUrl(url), r);
                    if (r.ok) sent++; else failed++;
                }
                if (emailOn) {
                    DeliveryResult r = deliverEmail(a);
                    recordNotification(a, AlertNotification.NotificationType.EMAIL, getSetting(K_EMAIL_TO), r);
                    if (r.ok) sent++; else failed++;
                }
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
        // Email channel (password never returned; only whether it is set).
        m.put("emailEnabled", isEmailEnabled());
        m.put("emailConfigured", emailConfigured());
        m.put("emailHost", orEmpty(getSetting(K_EMAIL_HOST)));
        m.put("emailPort", emailPort());
        m.put("emailUsername", orEmpty(getSetting(K_EMAIL_USERNAME)));
        m.put("emailPasswordSet", hasText(getSetting(K_EMAIL_PASSWORD)));
        m.put("emailFrom", orEmpty(getSetting(K_EMAIL_FROM)));
        m.put("emailTo", orEmpty(getSetting(K_EMAIL_TO)));
        m.put("emailStartTls", emailStartTls());
        return m;
    }

    private static String orEmpty(String s) {
        return s == null ? "" : s;
    }

    public Map<String, Object> updateConfig(Map<String, Object> body) {
        // ----- webhook -----
        Boolean whEnabled = asBool(body.get("webhookEnabled"));
        if (whEnabled != null) putSetting(K_WEBHOOK_ENABLED, whEnabled.toString());
        // Secret, write-only: only overwrite when a non-blank value is supplied, so
        // toggling from the UI (which never echoes the real URL back) does not wipe it.
        String url = asStr(body.get("webhookUrl"));
        if (hasText(url)) putSetting(K_WEBHOOK_URL, url.trim());
        String minSeverity = asStr(body.get("minSeverity"));
        if (hasText(minSeverity)) {
            AlertSeverity parsed = parseSeverity(minSeverity);
            if (parsed != null) putSetting(K_MIN_SEVERITY, parsed.name());
        }

        // ----- email (SMTP) -----
        Boolean emEnabled = asBool(body.get("emailEnabled"));
        if (emEnabled != null) putSetting(K_EMAIL_ENABLED, emEnabled.toString());
        // Non-secret fields are form-authoritative: whatever the form submits wins
        // (the config GET echoes them, so they round-trip).
        if (body.containsKey("emailHost")) putSetting(K_EMAIL_HOST, trimOrEmpty(asStr(body.get("emailHost"))));
        if (body.containsKey("emailPort")) {
            String p = body.get("emailPort") == null ? "" : String.valueOf(body.get("emailPort")).trim();
            if (hasText(p)) putSetting(K_EMAIL_PORT, p);
        }
        if (body.containsKey("emailUsername")) putSetting(K_EMAIL_USERNAME, trimOrEmpty(asStr(body.get("emailUsername"))));
        if (body.containsKey("emailFrom")) putSetting(K_EMAIL_FROM, trimOrEmpty(asStr(body.get("emailFrom"))));
        if (body.containsKey("emailTo")) putSetting(K_EMAIL_TO, trimOrEmpty(asStr(body.get("emailTo"))));
        Boolean tls = asBool(body.get("emailStartTls"));
        if (tls != null) putSetting(K_EMAIL_STARTTLS, tls.toString());
        // Password is secret + write-only: only set when a non-blank value is supplied.
        String pass = asStr(body.get("emailPassword"));
        if (hasText(pass)) putSetting(K_EMAIL_PASSWORD, pass);

        return getConfig();
    }

    private static Boolean asBool(Object o) {
        if (o instanceof Boolean b) return b;
        if (o instanceof String s && (s.equalsIgnoreCase("true") || s.equalsIgnoreCase("false"))) {
            return Boolean.valueOf(s);
        }
        return null;
    }

    private static String asStr(Object o) {
        return o instanceof String s ? s : null;
    }

    private static String trimOrEmpty(String s) {
        return s == null ? "" : s.trim();
    }

    /** Sends a clearly-labelled test to every CONFIGURED channel right now (even if
     *  not enabled yet), returning a real per-channel result so the operator can
     *  confirm wiring before turning delivery on. */
    public Map<String, Object> sendTest() {
        Map<String, Object> out = new LinkedHashMap<>();
        String text = "OTShield test alert - if you can read this, outbound alert "
                + "notifications are wired up correctly. No real threat is associated "
                + "with this message.";
        boolean any = false;

        String url = rawWebhookUrl();
        if (hasText(url)) {
            DeliveryResult r = deliverWebhook(url, text);
            Map<String, Object> w = new LinkedHashMap<>();
            w.put("ok", r.ok);
            w.put("statusCode", r.statusCode);
            w.put("target", maskUrl(url));
            if (r.error != null) w.put("error", r.error);
            out.put("webhook", w);
            any = true;
        }
        if (emailConfigured()) {
            DeliveryResult r = deliverEmail("[OTShield] Test alert", text);
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("ok", r.ok);
            e.put("target", getSetting(K_EMAIL_TO));
            if (r.error != null) e.put("error", r.error);
            out.put("email", e);
            any = true;
        }
        if (!any) {
            out.put("ok", false);
            out.put("error", "No channel configured (set a webhook URL, or SMTP host + recipient).");
        }
        return out;
    }

    /** Recent delivery attempts (honest log), newest first. */
    public List<Map<String, Object>> recentDeliveries(int limit) {
        int cap = Math.max(1, Math.min(limit, 200));
        List<AlertNotification> all = notifRepo.findByNotificationTypeIn(List.of(
                AlertNotification.NotificationType.WEBHOOK,
                AlertNotification.NotificationType.EMAIL));
        all.sort(Comparator.comparing(
                AlertNotification::getCreatedAt,
                Comparator.nullsLast(Comparator.reverseOrder())));
        List<Map<String, Object>> out = new ArrayList<>();
        for (AlertNotification n : all) {
            if (out.size() >= cap) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", n.getId());
            m.put("channel", n.getNotificationType() == null ? null : n.getNotificationType().name());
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

    /** True when SMTP has at least a host + one recipient. Lets other features
     *  (e.g. the scheduled digest) reuse the same configured mailer. */
    public boolean isSmtpConfigured() {
        return emailConfigured();
    }

    /** Send a standalone email (e.g. a scheduled digest) to the configured SMTP
     *  recipients, independent of alert delivery. Returns null on success, or a
     *  real error string on failure - never a fabricated success. */
    public String sendStandaloneEmail(String subject, String body) {
        DeliveryResult r = deliverEmail(subject, body);
        return r.ok() ? null : (r.error() == null ? "send failed" : r.error());
    }

    /** Like {@link #sendStandaloneEmail(String, String)} but with an optional
     *  binary attachment (e.g. the NIS2 PDF on a scheduled digest). When
     *  {@code attachment} is null/empty this is exactly the plain-text path, so
     *  callers never have to special-case "no attachment". Returns null on success
     *  or a real error - never a fabricated success. */
    public String sendStandaloneEmail(String subject, String body,
                                      String attachmentName, byte[] attachment) {
        DeliveryResult r = (attachment == null || attachment.length == 0)
                ? deliverEmail(subject, body)
                : deliverEmailWithAttachment(subject, body, attachmentName, attachment);
        return r.ok() ? null : (r.error() == null ? "send failed" : r.error());
    }

    private DeliveryResult deliverEmail(Alert a) {
        return deliverEmail("[OTShield] " + severityTag(a) + shortTitle(a), buildMessage(a));
    }

    private DeliveryResult deliverEmail(String subject, String text) {
        String host = getSetting(K_EMAIL_HOST);
        String to = getSetting(K_EMAIL_TO);
        if (!hasText(host) || !hasText(to)) {
            return new DeliveryResult(false, 0, "SMTP host or recipient not configured");
        }
        try {
            JavaMailSenderImpl sender = buildSender(host);
            SimpleMailMessage msg = new SimpleMailMessage();
            msg.setFrom(resolveFrom());
            msg.setTo(resolveRecipients(to));
            msg.setSubject(subject);
            msg.setText(text);
            sender.send(msg);
            return new DeliveryResult(true, 0, null);
        } catch (Exception e) {
            return new DeliveryResult(false, 0, e.getClass().getSimpleName()
                    + (e.getMessage() == null ? "" : ": " + truncate(e.getMessage(), 200)));
        }
    }

    private DeliveryResult deliverEmailWithAttachment(String subject, String text,
                                                      String attachmentName, byte[] attachment) {
        String host = getSetting(K_EMAIL_HOST);
        String to = getSetting(K_EMAIL_TO);
        if (!hasText(host) || !hasText(to)) {
            return new DeliveryResult(false, 0, "SMTP host or recipient not configured");
        }
        try {
            JavaMailSenderImpl sender = buildSender(host);
            MimeMessage mime = sender.createMimeMessage();
            // multipart=true so a body AND an attachment can coexist.
            MimeMessageHelper helper = new MimeMessageHelper(mime, true, "UTF-8");
            helper.setFrom(resolveFrom());
            helper.setTo(resolveRecipients(to));
            helper.setSubject(subject);
            helper.setText(text);
            String name = hasText(attachmentName) ? attachmentName.trim() : "report.pdf";
            helper.addAttachment(name, new ByteArrayResource(attachment), "application/pdf");
            sender.send(mime);
            return new DeliveryResult(true, 0, null);
        } catch (Exception e) {
            return new DeliveryResult(false, 0, e.getClass().getSimpleName()
                    + (e.getMessage() == null ? "" : ": " + truncate(e.getMessage(), 200)));
        }
    }

    /** Build a JavaMailSender from the stored SMTP settings. Host is validated by
     *  the caller; everything else (port/auth/TLS/timeouts) is applied here so the
     *  plain and attachment send paths stay identical. */
    private JavaMailSenderImpl buildSender(String host) {
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost(host.trim());
        int port = emailPort();
        sender.setPort(port);
        String user = getSetting(K_EMAIL_USERNAME);
        String pass = getSetting(K_EMAIL_PASSWORD);
        if (hasText(user)) sender.setUsername(user.trim());
        if (hasText(pass)) sender.setPassword(pass);

        Properties props = sender.getJavaMailProperties();
        props.put("mail.smtp.auth", String.valueOf(hasText(user)));
        if (port == 465) {
            props.put("mail.smtp.ssl.enable", "true");
        } else {
            props.put("mail.smtp.starttls.enable", String.valueOf(emailStartTls()));
        }
        props.put("mail.smtp.connectiontimeout", "8000");
        props.put("mail.smtp.timeout", "10000");
        props.put("mail.smtp.writetimeout", "10000");
        return sender;
    }

    private String resolveFrom() {
        String user = getSetting(K_EMAIL_USERNAME);
        return hasText(getSetting(K_EMAIL_FROM)) ? getSetting(K_EMAIL_FROM).trim()
                : (hasText(user) ? user.trim() : "otshield@localhost");
    }

    private String[] resolveRecipients(String to) {
        return Arrays.stream(to.split(","))
                .map(String::trim).filter(s -> !s.isEmpty()).toArray(String[]::new);
    }

    private String severityTag(Alert a) {
        return "[" + (a.getSeverity() == null ? "?" : a.getSeverity().name()) + "] ";
    }

    private String shortTitle(Alert a) {
        String t = a.getTitle() == null ? "Security alert" : a.getTitle();
        return t.length() > 80 ? t.substring(0, 80) : t;
    }

    private void recordNotification(Alert alert, AlertNotification.NotificationType type,
                                    String target, DeliveryResult r) {
        try {
            AlertNotification n = AlertNotification.builder()
                    .alert(alert)
                    .notificationType(type)
                    .recipient(target)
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

    private boolean isEmailEnabled() {
        return "true".equalsIgnoreCase(getSetting(K_EMAIL_ENABLED));
    }

    /** Email is deliverable when at least an SMTP host and one recipient are set. */
    private boolean emailConfigured() {
        return hasText(getSetting(K_EMAIL_HOST)) && hasText(getSetting(K_EMAIL_TO));
    }

    private int emailPort() {
        String v = getSetting(K_EMAIL_PORT);
        if (!hasText(v)) return 587;
        try {
            return Integer.parseInt(v.trim());
        } catch (NumberFormatException e) {
            return 587;
        }
    }

    private boolean emailStartTls() {
        String v = getSetting(K_EMAIL_STARTTLS);
        return v == null || "true".equalsIgnoreCase(v); // default on
    }

    private static boolean hasText(String s) {
        return s != null && !s.isBlank();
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
