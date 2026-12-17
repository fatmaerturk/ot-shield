package com.safetech.otshield.config;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

/**
 * Server-side request timing for every {@code /api} and {@code /pcap} call, to
 * find slow dashboard pages from real usage instead of guessing.
 *
 * <ul>
 *   <li>Any request taking &ge; {@value #SLOW_MS}ms is logged on its own line
 *       ({@code SLOW API ...}).</li>
 *   <li>Every {@value #SUMMARY_PERIOD_MS}ms, per-endpoint count / avg / max
 *       for that period is logged ({@code API timing ...}), slowest first, then
 *       reset.</li>
 * </ul>
 * Paths are normalised (UUIDs, numbers, IPs -> {id}) so one endpoint is one
 * row. This is the time spent inside the backend (filters + handler + DB); the
 * browser additionally pays the network round-trip. Responses are untouched.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
@Slf4j
public class RequestTimingFilter extends OncePerRequestFilter {

    static final long SLOW_MS = 300;
    static final long SUMMARY_PERIOD_MS = 300_000;

    private static final Pattern UUID = Pattern.compile(
            "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    private static final Pattern IPV4 = Pattern.compile("\\b\\d{1,3}(\\.\\d{1,3}){3}\\b");
    private static final Pattern NUM = Pattern.compile("/\\d+(?=/|$)");

    /** endpoint -> {count, totalMs, maxMs} for the current period. */
    private final Map<String, AtomicLong[]> stats = new ConcurrentHashMap<>();

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String uri = request.getRequestURI();
        return uri == null || !(uri.startsWith("/api/") || uri.startsWith("/pcap/"));
    }

    private final org.springframework.beans.factory.ObjectProvider<com.safetech.otshield.service.decoy.DecoyService> decoyProvider;

    public RequestTimingFilter(
            org.springframework.beans.factory.ObjectProvider<com.safetech.otshield.service.decoy.DecoyService> decoyProvider) {
        this.decoyProvider = decoyProvider;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        long start = System.nanoTime();
        // Decoy endpoints get a per-phase breakdown (see DecoyRequestTiming).
        boolean decoy = DecoyRequestTiming.applies(request);
        com.safetech.otshield.service.decoy.DecoyService decoySvc =
                decoy ? DecoyRequestTiming.resolve(decoyProvider) : null;
        DecoyRequestTiming.CountingResponse counting = null;
        if (decoy) {
            DecoyRequestTiming.begin(request, start, decoySvc);
            counting = new DecoyRequestTiming.CountingResponse(response);
        }
        try {
            chain.doFilter(request, counting != null ? counting : response);
        } finally {
            long end = System.nanoTime();
            long ms = (end - start) / 1_000_000;
            String key = request.getMethod() + " " + normalise(request.getRequestURI());
            if (decoy) {
                try {
                    DecoyRequestTiming.end(request, response, end, key, counting.bytes(), decoySvc);
                } catch (Exception ignored) { /* diagnostics must never break a response */ }
            }
            AtomicLong[] s = stats.computeIfAbsent(key,
                    k -> new AtomicLong[]{new AtomicLong(), new AtomicLong(), new AtomicLong()});
            s[0].incrementAndGet();
            s[1].addAndGet(ms);
            s[2].accumulateAndGet(ms, Math::max);
            if (ms >= SLOW_MS) {
                log.info("SLOW API {}ms status={} {}{}", ms, response.getStatus(), key,
                        request.getQueryString() != null ? "?" + request.getQueryString() : "");
            }
        }
    }

    static String normalise(String uri) {
        String u = UUID.matcher(uri).replaceAll("{id}");
        u = IPV4.matcher(u).replaceAll("{ip}");
        return NUM.matcher(u).replaceAll("/{n}");
    }

    @Scheduled(fixedDelay = SUMMARY_PERIOD_MS, initialDelay = SUMMARY_PERIOD_MS)
    public void logSummary() {
        if (stats.isEmpty()) return;
        List<Map.Entry<String, AtomicLong[]>> rows = new ArrayList<>(stats.entrySet());
        stats.clear();
        rows.sort((a, b) -> Long.compare(b.getValue()[2].get(), a.getValue()[2].get()));
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, AtomicLong[]> e : rows) {
            long n = e.getValue()[0].get();
            sb.append(String.format("%n  max=%5dms avg=%5dms n=%4d  %s",
                    e.getValue()[2].get(), n == 0 ? 0 : e.getValue()[1].get() / n, n, e.getKey()));
        }
        log.info("API timing (last {}s, slowest first):{}", SUMMARY_PERIOD_MS / 1000, sb);
    }
}
