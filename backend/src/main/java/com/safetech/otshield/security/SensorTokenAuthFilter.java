package com.safetech.otshield.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.lang.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;

/**
 * Machine authentication for the headless SPAN sensor.
 *
 * <p>The pcap upload endpoints ({@code /api/upload/**}) require authentication
 * (see SecurityConfig), but a capture sensor has no interactive login and so no
 * JWT. This filter lets it authenticate with a dedicated, per-deployment
 * <b>sensor ingest token</b> (config {@code otshield.sensor.ingest-token}, env
 * {@code SENSOR_INGEST_TOKEN}) presented as {@code Authorization: Bearer <token>}.
 *
 * <p>Scope is deliberately narrow:
 * <ul>
 *   <li>Only acts on {@code /api/upload/**} - the sensor token grants upload and
 *       nothing else (it is authenticated as {@code ROLE_SENSOR}, which has no
 *       read authority on the rest of the API).</li>
 *   <li>Does nothing when the token is unset (feature off) or the bearer does not
 *       match - the request then falls through to the JWT filter, so the browser
 *       (JWT) and unauthenticated (401) paths are unchanged.</li>
 * </ul>
 *
 * <p>Runs before {@link JwtAuthenticationFilter}; that filter only sets auth when
 * the context is still empty, so a sensor that authenticates here is left intact.
 * This mirrors the existing token-based machine auth for the honeypot ingest.
 */
@Component
public class SensorTokenAuthFilter extends OncePerRequestFilter {

    @Value("${otshield.sensor.ingest-token:}")
    private String sensorToken;

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain
    ) throws ServletException, IOException {

        // Only the upload surface, and only when a sensor token is configured.
        String path = request.getServletPath();
        if (sensorToken == null || sensorToken.isBlank()
                || path == null || !path.startsWith("/api/upload/")
                || SecurityContextHolder.getContext().getAuthentication() != null) {
            filterChain.doFilter(request, response);
            return;
        }

        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String presented = authHeader.substring(7);
            if (constantTimeEquals(presented, sensorToken)) {
                String sensorId = request.getHeader("X-Sensor-Id");
                if (sensorId == null || sensorId.isBlank()) sensorId = "span-sensor";
                var auth = new UsernamePasswordAuthenticationToken(
                        "sensor:" + sensorId,
                        null,
                        List.of(new SimpleGrantedAuthority("ROLE_SENSOR")));
                auth.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
                SecurityContextHolder.getContext().setAuthentication(auth);
            }
        }

        filterChain.doFilter(request, response);
    }

    /** Length-aware constant-time comparison to avoid leaking the token by timing. */
    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }
}
