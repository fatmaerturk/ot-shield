package com.safetech.otshield.service;

import com.safetech.otshield.model.AppSetting;
import com.safetech.otshield.model.AuditLog;
import com.safetech.otshield.repository.AppSettingRepository;
import com.safetech.otshield.repository.AuditLogRepository;
import com.safetech.otshield.repository.HoneypotLogRepository;
import com.safetech.otshield.repository.AlertRepository;
import com.safetech.otshield.repository.UserRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Service;

import java.time.temporal.ChronoUnit;

import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Backing service for the unified Settings page. Holds in-memory mutable
 * configuration (tunnel URL, alert thresholds, severity toggles, etc.) and
 * exposes data for the System / Audit / API Keys tabs.
 *
 * Persistence note: settings are kept in-memory for now and could be
 * promoted to a config table later. Audit log is fully persisted.
 */
@Service
public class SettingsService {

    private final AuditLogRepository auditRepo;
    private final HoneypotLogRepository honeypotRepo;
    private final AlertRepository alertRepo;
    private final UserRepository userRepo;
    private final AppSettingRepository settingsRepo;
    private final ObjectMapper json = new ObjectMapper();

    /** Derived from env, never persisted (surfaced read-only; rotated via the .env). */
    private static final String DERIVED_INGEST_TOKEN = "ingestToken";

    @Value("${honeypot.ingest.token:}")
    private String configuredIngestToken;

    /** Real build version, filtered from the Maven project version at build time. */
    @Value("${otshield.version:dev}")
    private String backendVersion;

    private final Environment environment;

    /** Mutable runtime settings - persisted in memory only. */
    private final Map<String, Object> runtimeSettings = new ConcurrentHashMap<>();

    public SettingsService(AuditLogRepository auditRepo,
                           HoneypotLogRepository honeypotRepo,
                           AlertRepository alertRepo,
                           UserRepository userRepo,
                           AppSettingRepository settingsRepo,
                           Environment environment) {
        this.auditRepo = auditRepo;
        this.honeypotRepo = honeypotRepo;
        this.alertRepo = alertRepo;
        this.userRepo = userRepo;
        this.settingsRepo = settingsRepo;
        this.environment = environment;

        // Defaults. The ingest token is NOT hardcoded here - it is populated from
        // the configured honeypot.ingest.token in init() below, after @Value
        // injection (constructor runs before field injection).
        runtimeSettings.put("tunnelUrl", "");  // legacy field; the public URL is fronted by Caddy, no tunnel
        runtimeSettings.put("alertSeverityFloor", "MEDIUM");
        runtimeSettings.put("emailNotifications", false);
        runtimeSettings.put("slackWebhook", "");
        runtimeSettings.put("retentionMonths", 6);
        runtimeSettings.put("theme", "light");
        runtimeSettings.put("language", "en");
        runtimeSettings.put("dateFormat", "ISO");
        runtimeSettings.put("defaultLanding", "/attack-intelligence");
    }

    /**
     * Surface the ACTUAL configured ingest token (from honeypot.ingest.token /
     * the HONEYPOT_INGEST_TOKEN env var) in the Settings API, instead of a
     * hardcoded literal baked into the source. Runs after @Value injection.
     * Empty when unconfigured - the UI then shows no token rather than a stale
     * committed secret.
     */
    @PostConstruct
    void init() {
        // Load persisted settings over the in-code defaults so operator changes
        // survive restarts. Done before ingestToken so a stale persisted token
        // (if any legacy row exists) can never shadow the real env-derived value.
        try {
            for (AppSetting s : settingsRepo.findAll()) {
                if (DERIVED_INGEST_TOKEN.equals(s.getKey())) continue;   // never load a derived value
                try {
                    runtimeSettings.put(s.getKey(), json.readValue(s.getValue(), Object.class));
                } catch (Exception ignored) { /* skip a malformed row, keep the default */ }
            }
        } catch (Exception ignored) { /* table missing on first boot before migrate: keep defaults */ }

        // ingestToken is ALWAYS the configured env value, never persisted.
        runtimeSettings.put(DERIVED_INGEST_TOKEN, configuredIngestToken == null ? "" : configuredIngestToken);
    }

    // ───────────────────────────────────────────────────────────
    // SETTINGS GET/UPDATE
    // ───────────────────────────────────────────────────────────
    public Map<String, Object> getAllSettings() {
        return new LinkedHashMap<>(runtimeSettings);
    }

    public Map<String, Object> updateSettings(Map<String, Object> updates, String actor, String sourceIp) {
        Map<String, Object> changed = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : updates.entrySet()) {
            Object oldVal = runtimeSettings.get(e.getKey());
            if (!Objects.equals(oldVal, e.getValue())) {
                runtimeSettings.put(e.getKey(), e.getValue());
                persist(e.getKey(), e.getValue());   // write through so it survives restart
                changed.put(e.getKey(), Map.of("from", oldVal == null ? "" : oldVal, "to", e.getValue()));
            }
        }
        if (!changed.isEmpty()) {
            log(actor, "SETTINGS_UPDATED",
                "Updated " + changed.size() + " setting(s): " + String.join(", ", changed.keySet()),
                "settings", null, sourceIp, "SUCCESS");
        }
        return runtimeSettings;
    }

    /**
     * Persist one setting (JSON-encoded so scalar types round-trip). The
     * env-derived ingest token is never written. Best-effort: a failure leaves
     * the in-memory value in force for this process.
     */
    private void persist(String key, Object value) {
        if (DERIVED_INGEST_TOKEN.equals(key)) return;
        try {
            AppSetting row = settingsRepo.findById(key).orElseGet(() -> new AppSetting(key, null));
            row.setValue(json.writeValueAsString(value));
            row.setUpdatedAt(LocalDateTime.now());
            settingsRepo.save(row);
        } catch (Exception ignored) { /* best-effort persistence */ }
    }

    // ───────────────────────────────────────────────────────────
    // SYSTEM STATUS
    // ───────────────────────────────────────────────────────────
    public Map<String, Object> getSystemStatus() {
        Map<String, Object> status = new LinkedHashMap<>();

        // Versioning - real build version + active Spring profile, not placeholders.
        status.put("backendVersion", backendVersion);
        status.put("javaVersion", System.getProperty("java.version"));
        String[] profiles = environment.getActiveProfiles();
        status.put("springProfile", profiles.length == 0 ? "default" : String.join(",", profiles));

        // Database stats + a genuine reachability probe (a count that throws if the
        // DB is down). dbReachable reflects the real outcome instead of a constant.
        Map<String, Object> dbStats = new LinkedHashMap<>();
        boolean dbReachable;
        try {
            dbStats.put("honeypotLogs", honeypotRepo.count());
            dbStats.put("alerts", alertRepo.count());
            dbStats.put("auditLogs", auditRepo.count());
            dbStats.put("users", userRepo.count());
            dbReachable = true;
        } catch (Exception e) {
            dbReachable = false;
        }
        status.put("database", dbStats);

        // Process / runtime
        Runtime rt = Runtime.getRuntime();
        Map<String, Object> runtime = new LinkedHashMap<>();
        runtime.put("totalMemoryMB", rt.totalMemory() / (1024 * 1024));
        runtime.put("freeMemoryMB", rt.freeMemory() / (1024 * 1024));
        runtime.put("maxMemoryMB", rt.maxMemory() / (1024 * 1024));
        runtime.put("availableProcessors", rt.availableProcessors());
        runtime.put("uptime", System.currentTimeMillis()); // crude
        status.put("runtime", runtime);

        // Health flags
        Map<String, Object> health = new LinkedHashMap<>();
        health.put("databaseReachable", dbReachable);
        health.put("ingestEndpointEnabled", configuredIngestToken != null && !configuredIngestToken.isBlank());
        health.put("retentionCompliant", isRetentionCompliant());
        status.put("health", health);

        return status;
    }

    /**
     * Retention is "compliant" only when we can actually demonstrate at least the
     * configured number of months of retained evidence (oldest honeypot event age
     * >= requiredMonths). We never claim compliance unconditionally; a young
     * deployment is honestly reported as not-yet-compliant until it has the history.
     */
    private boolean isRetentionCompliant() {
        Object rm = runtimeSettings.get("retentionMonths");
        long requiredMonths = (rm instanceof Number n) ? n.longValue() : 6;
        try {
            LocalDateTime oldest = honeypotRepo.findOldestTimestamp();
            if (oldest == null) return false;
            return ChronoUnit.MONTHS.between(oldest, LocalDateTime.now()) >= requiredMonths;
        } catch (Exception e) {
            return false;
        }
    }

    // ───────────────────────────────────────────────────────────
    // AUDIT LOG
    // ───────────────────────────────────────────────────────────
    public List<Map<String, Object>> getAuditLog(int limit) {
        List<AuditLog> rows = auditRepo.findAllByOrderByCreatedAtDesc();
        if (rows.size() > limit) rows = rows.subList(0, limit);
        return rows.stream().map(this::toAuditDto).collect(Collectors.toList());
    }

    public AuditLog log(String actor, String action, String description,
                        String targetType, String targetId, String sourceIp, String outcome) {
        AuditLog l = new AuditLog();
        l.setActor(actor == null ? "system" : actor);
        l.setAction(action);
        l.setDescription(description);
        l.setTargetType(targetType);
        l.setTargetId(targetId);
        l.setSourceIp(sourceIp);
        l.setOutcome(outcome == null ? "SUCCESS" : outcome);
        l.setCreatedAt(LocalDateTime.now());
        try {
            return auditRepo.save(l);
        } catch (Exception e) {
            return l;
        }
    }

    private Map<String, Object> toAuditDto(AuditLog l) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", l.getId());
        m.put("actor", l.getActor());
        m.put("action", l.getAction());
        m.put("description", l.getDescription());
        m.put("targetType", l.getTargetType());
        m.put("targetId", l.getTargetId());
        m.put("sourceIp", l.getSourceIp());
        m.put("outcome", l.getOutcome());
        m.put("createdAt", l.getCreatedAt() == null ? null : l.getCreatedAt().toString());
        return m;
    }

    // ───────────────────────────────────────────────────────────
    // TUNNEL / FORWARDER STATUS
    // ───────────────────────────────────────────────────────────
    public Map<String, Object> getTunnelStatus() {
        Map<String, Object> t = new LinkedHashMap<>();
        t.put("tunnelUrl", runtimeSettings.get("tunnelUrl"));
        t.put("ingestToken", maskToken((String) runtimeSettings.get("ingestToken")));
        t.put("ingestEnabled", configuredIngestToken != null && !configuredIngestToken.isBlank());

        // Recent ingest activity proxy: count last hour honeypot rows. A SQL
        // COUNT(*) over the time index - not a full-table hydrate into Java just
        // to count a one-hour slice of the ~126K-row honeypot_logs table.
        LocalDateTime hourAgo = LocalDateTime.now().minusHours(1);
        long lastHour = honeypotRepo.countByTimestampGreaterThanEqual(hourAgo);
        t.put("eventsLastHour", lastHour);
        t.put("totalEvents", honeypotRepo.count());
        return t;
    }

    private String maskToken(String token) {
        if (token == null || token.length() < 12) return "****";
        return token.substring(0, 4) + "..." + token.substring(token.length() - 4);
    }
}
