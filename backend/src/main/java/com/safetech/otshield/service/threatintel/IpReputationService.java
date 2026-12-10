package com.safetech.otshield.service.threatintel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Server-side IP-reputation enrichment against VirusTotal and AbuseIPDB.
 *
 * <p>The provider API keys live ONLY here, read from the environment
 * ({@code VIRUSTOTAL_API_KEY} / {@code ABUSEIPDB_API_KEY}). They are never sent
 * to the browser and never appear in the client bundle - the frontend calls
 * {@code GET /api/intel/ip-reputation/{ip}} (authenticated) and this service
 * makes the outbound call. This replaces the old frontend path, which embedded
 * the keys in the source and relayed them through public CORS proxies.
 *
 * <p>No fabrication: if a key is unset, or the provider errors/times out, that
 * provider's slice comes back {@code null} and the UI shows N/A. Results are
 * cached per IP (6h) to stay inside the free-tier rate limits (VT ~500/day,
 * AbuseIPDB ~1000/day).
 */
@Service
@Slf4j
public class IpReputationService {

    @Value("${otshield.intel.virustotal.api-key:}")
    private String virusTotalKey;

    @Value("${otshield.intel.abuseipdb.api-key:}")
    private String abuseIpdbKey;

    private static final long CACHE_TTL_MS = 6 * 60 * 60 * 1000L; // 6h
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(6);

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();
    private final ObjectMapper mapper = new ObjectMapper();

    private record CacheEntry(long at, Map<String, Object> value) {}
    private final Map<String, CacheEntry> cache = new ConcurrentHashMap<>();

    /** Whether at least one provider key is configured (for the UI status line). */
    public boolean isEnabled() {
        return isSet(virusTotalKey) || isSet(abuseIpdbKey);
    }

    public boolean virusTotalEnabled() { return isSet(virusTotalKey); }
    public boolean abuseIpdbEnabled() { return isSet(abuseIpdbKey); }

    /**
     * @return {@code { "virustotal": {...}|null, "abuseipdb": {...}|null }} in the
     *         field shapes the Alerts enrichment combiner already expects.
     */
    public Map<String, Object> lookup(String ip) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (ip == null || ip.isBlank()) {
            out.put("virustotal", null);
            out.put("abuseipdb", null);
            return out;
        }

        CacheEntry cached = cache.get(ip);
        if (cached != null && System.currentTimeMillis() - cached.at() < CACHE_TTL_MS) {
            return cached.value();
        }

        out.put("virustotal", isSet(virusTotalKey) ? queryVirusTotal(ip) : null);
        out.put("abuseipdb", isSet(abuseIpdbKey) ? queryAbuseIpdb(ip) : null);

        cache.put(ip, new CacheEntry(System.currentTimeMillis(), out));
        return out;
    }

    /**
     * VirusTotal v3 - GET /api/v3/ip_addresses/{ip}, header x-apikey. Mapped to the
     * positives/total/last_analysis_stats shape the combiner reads.
     */
    private Map<String, Object> queryVirusTotal(String ip) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://www.virustotal.com/api/v3/ip_addresses/" + enc(ip)))
                    .timeout(HTTP_TIMEOUT)
                    .header("x-apikey", virusTotalKey)
                    .header("Accept", "application/json")
                    .GET()
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                log.debug("VirusTotal {} for {}", resp.statusCode(), ip);
                return null;
            }
            JsonNode attrs = mapper.readTree(resp.body()).path("data").path("attributes");
            if (attrs.isMissingNode()) return null;

            JsonNode stats = attrs.path("last_analysis_stats");
            int malicious = stats.path("malicious").asInt(0);
            int suspicious = stats.path("suspicious").asInt(0);
            int harmless = stats.path("harmless").asInt(0);
            int undetected = stats.path("undetected").asInt(0);
            int timeout = stats.path("timeout").asInt(0);
            int total = malicious + suspicious + harmless + undetected + timeout;

            Map<String, Object> vt = new LinkedHashMap<>();
            vt.put("source", "VirusTotal");
            vt.put("positives", malicious + suspicious);
            vt.put("total", total);
            Map<String, Object> las = new LinkedHashMap<>();
            las.put("malicious", malicious);
            las.put("suspicious", suspicious);
            las.put("harmless", harmless);
            las.put("undetected", undetected);
            las.put("timeout", timeout);
            vt.put("last_analysis_stats", las);
            if (attrs.hasNonNull("country")) vt.put("country", attrs.get("country").asText());
            if (attrs.hasNonNull("as_owner")) vt.put("as_owner", attrs.get("as_owner").asText());
            return vt;
        } catch (Exception e) {
            log.debug("VirusTotal lookup failed for {}: {}", ip, e.toString());
            return null;
        }
    }

    /**
     * AbuseIPDB v2 - GET /api/v2/check?ipAddress=..&maxAgeInDays=90, header Key.
     */
    private Map<String, Object> queryAbuseIpdb(String ip) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.abuseipdb.com/api/v2/check?ipAddress=" + enc(ip)
                            + "&maxAgeInDays=90"))
                    .timeout(HTTP_TIMEOUT)
                    .header("Key", abuseIpdbKey)
                    .header("Accept", "application/json")
                    .GET()
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() != 200) {
                log.debug("AbuseIPDB {} for {}", resp.statusCode(), ip);
                return null;
            }
            JsonNode data = mapper.readTree(resp.body()).path("data");
            if (data.isMissingNode() || !data.has("abuseConfidenceScore")) return null;

            Map<String, Object> ab = new LinkedHashMap<>();
            ab.put("source", "AbuseIPDB");
            ab.put("abuseConfidenceScore", data.path("abuseConfidenceScore").asInt(0));
            if (data.hasNonNull("countryCode")) ab.put("countryCode", data.get("countryCode").asText());
            if (data.hasNonNull("isp")) ab.put("isp", data.get("isp").asText());
            if (data.hasNonNull("domain")) ab.put("domain", data.get("domain").asText());
            ab.put("totalReports", data.path("totalReports").asInt(0));
            ab.put("numDistinctUsers", data.path("numDistinctUsers").asInt(0));
            if (data.hasNonNull("lastReportedAt")) ab.put("lastReportedAt", data.get("lastReportedAt").asText());
            return ab;
        } catch (Exception e) {
            log.debug("AbuseIPDB lookup failed for {}: {}", ip, e.toString());
            return null;
        }
    }

    private static boolean isSet(String s) {
        return s != null && !s.isBlank();
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
