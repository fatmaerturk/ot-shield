package com.safetech.otshield.controller;

import com.safetech.otshield.service.alerting.AlertDispatchService;
import com.safetech.otshield.service.alerting.DigestReportService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Outbound alert-notification configuration and delivery log.
 *
 * <p>Lets an admin point OTShield at a webhook (Slack / Teams / any endpoint that
 * accepts a {@code {"text": ...}} body), choose a severity floor, fire a test, and
 * review real delivery results. The actual dispatch runs on a schedule in
 * {@link AlertDispatchService}; this controller is the thin config/ops surface.
 *
 * <p>Gated to ADMIN in SecurityConfig: the webhook URL is sensitive and the config
 * is operational.
 */
@RestController
@RequestMapping("/api/alerting")
public class AlertingController {

    private final AlertDispatchService dispatch;
    private final DigestReportService digest;

    public AlertingController(AlertDispatchService dispatch, DigestReportService digest) {
        this.dispatch = dispatch;
        this.digest = digest;
    }

    /** Current config (webhook URL is returned masked, never in full). Includes the
     *  scheduled-digest settings, which reuse the same SMTP mailer. */
    @GetMapping("/config")
    public ResponseEntity<Map<String, Object>> getConfig() {
        Map<String, Object> m = new LinkedHashMap<>(dispatch.getConfig());
        m.putAll(digest.getDigestConfig());
        return ResponseEntity.ok(m);
    }

    /** Update webhook + email + digest config. Secret fields (webhookUrl,
     *  emailPassword) are write-only: omit/blank to keep the stored value. */
    @PutMapping("/config")
    public ResponseEntity<Map<String, Object>> updateConfig(@RequestBody Map<String, Object> body) {
        Map<String, Object> m = new LinkedHashMap<>(dispatch.updateConfig(body));
        digest.updateDigestConfig(body);
        m.putAll(digest.getDigestConfig());
        return ResponseEntity.ok(m);
    }

    /** Build and send a digest right now (ignores the schedule), so an admin can
     *  verify it. Returns the real send result - never a fabricated success. */
    @PostMapping("/digest/test")
    public ResponseEntity<Map<String, Object>> digestTest(@RequestBody(required = false) Map<String, Object> body) {
        String cadence = (body != null && body.get("digestCadence") instanceof String s) ? s : null;
        if (!dispatch.isSmtpConfigured()) {
            return ResponseEntity.ok(Map.of("ok", false,
                    "error", "SMTP is not configured (set host + recipient in the Email panel first)."));
        }
        String err = digest.sendNow(cadence);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", err == null);
        if (err != null) out.put("error", err);
        return ResponseEntity.ok(out);
    }

    /** Send a clearly-labelled test message to the configured webhook now. */
    @PostMapping("/test")
    public ResponseEntity<Map<String, Object>> test() {
        return ResponseEntity.ok(dispatch.sendTest());
    }

    /** Recent delivery attempts (honest SENT/FAILED log), newest first. */
    @GetMapping("/deliveries")
    public ResponseEntity<List<Map<String, Object>>> deliveries(
            @RequestParam(defaultValue = "50") int limit) {
        return ResponseEntity.ok(dispatch.recentDeliveries(limit));
    }
}
