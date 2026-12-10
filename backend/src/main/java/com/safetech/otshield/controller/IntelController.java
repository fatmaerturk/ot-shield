package com.safetech.otshield.controller;

import com.safetech.otshield.service.threatintel.IpReputationService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Server-side threat-intel proxy. Keeps the VirusTotal / AbuseIPDB API keys on
 * the backend (read from env) instead of the browser bundle. Authenticated by
 * default (not in SecurityConfig's permitAll list), so a valid JWT is required.
 */
@RestController
@RequestMapping("/api/intel")
@RequiredArgsConstructor
@Slf4j
public class IntelController {

    private final IpReputationService ipReputationService;

    /**
     * IP reputation from the configured providers, in the shape the Alerts
     * enrichment combiner expects: {@code { virustotal: {...}|null, abuseipdb:
     * {...}|null }}. A provider with no key, or that errors, comes back null.
     */
    @GetMapping("/ip-reputation/{ip}")
    public ResponseEntity<Map<String, Object>> ipReputation(@PathVariable String ip) {
        return ResponseEntity.ok(ipReputationService.lookup(ip));
    }

    /**
     * Whether server-side enrichment is configured, so the UI can show an honest
     * status line instead of claiming keys are active in the client.
     */
    @GetMapping("/ip-reputation/status")
    public ResponseEntity<Map<String, Object>> status() {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("enabled", ipReputationService.isEnabled());
        s.put("virustotal", ipReputationService.virusTotalEnabled());
        s.put("abuseipdb", ipReputationService.abuseIpdbEnabled());
        return ResponseEntity.ok(s);
    }
}
