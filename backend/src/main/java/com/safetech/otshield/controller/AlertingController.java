package com.safetech.otshield.controller;

import com.safetech.otshield.service.alerting.AlertDispatchService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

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

    public AlertingController(AlertDispatchService dispatch) {
        this.dispatch = dispatch;
    }

    /** Current config (webhook URL is returned masked, never in full). */
    @GetMapping("/config")
    public ResponseEntity<Map<String, Object>> getConfig() {
        return ResponseEntity.ok(dispatch.getConfig());
    }

    /** Update webhook + email config. Secret fields (webhookUrl, emailPassword) are
     *  write-only: omit/blank to keep the stored value. */
    @PutMapping("/config")
    public ResponseEntity<Map<String, Object>> updateConfig(@RequestBody Map<String, Object> body) {
        return ResponseEntity.ok(dispatch.updateConfig(body));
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
