package com.safetech.otshield.controller;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Lightweight, unauthenticated liveness/readiness probe for the container
 * orchestrator and the reverse proxy. Deliberately dependency-free (no Spring
 * Boot Actuator) so the only public surface is this one endpoint and its exact
 * behaviour is in-repo and reviewable.
 *
 * <p>{@code GET /api/health} returns:
 * <ul>
 *   <li><b>200</b> {@code {"status":"UP","db":"UP"}} when the app is serving and
 *       a {@code SELECT 1} against Postgres succeeds.</li>
 *   <li><b>503</b> {@code {"status":"DOWN","db":"DOWN"}} when the DB round-trip
 *       fails - so Docker's healthcheck keeps the container "starting/unhealthy"
 *       and the frontend's {@code depends_on: service_healthy} holds traffic
 *       until Postgres is actually reachable (this is what prevents the boot-time
 *       502s during a deploy).</li>
 * </ul>
 *
 * <p>The probe reports only UP/DOWN - no version, build or schema details - so it
 * leaks nothing useful to an unauthenticated caller.
 */
@RestController
@RequestMapping("/api/health")
@RequiredArgsConstructor
@Slf4j
public class HealthController {

    private final JdbcTemplate jdbcTemplate;

    @GetMapping
    public ResponseEntity<Map<String, String>> health() {
        Map<String, String> body = new LinkedHashMap<>();
        boolean dbUp;
        try {
            jdbcTemplate.queryForObject("SELECT 1", Integer.class);
            dbUp = true;
        } catch (Exception ex) {
            dbUp = false;
            log.warn("Health check: DB round-trip failed: {}", ex.getMessage());
        }
        body.put("status", dbUp ? "UP" : "DOWN");
        body.put("db", dbUp ? "UP" : "DOWN");
        return dbUp
                ? ResponseEntity.ok(body)
                : ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).body(body);
    }
}
