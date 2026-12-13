package com.safetech.otshield.security;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import com.safetech.otshield.security.CustomUserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import jakarta.servlet.http.HttpServletResponse;

import java.util.Arrays;

@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthFilter;
    private final SensorTokenAuthFilter sensorTokenAuthFilter;
    private final CustomUserDetailsService userDetailsService;

    // Comma-separated CORS allowed origins. Dev default is localhost; prod sets
    // the public origin(s) via CORS_ALLOWED_ORIGINS (see application-prod.properties).
    // The browser sends an Origin header even for same-origin POSTs behind a
    // reverse proxy (scheme differs), so the public URL MUST be listed here or
    // Spring rejects the request with 403 "Invalid CORS request".
    @org.springframework.beans.factory.annotation.Value(
        "${cors.allowed-origins:http://localhost:3000,http://127.0.0.1:3000}")
    private String allowedOrigins;

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))
            .csrf()
            .disable()
            .authorizeHttpRequests()
            // Public by necessity - these cannot rely on a per-request user JWT:
            //   /api/auth              login / register (issues the JWT)
            //   /api/honeypot          ingest sidecar authenticates with its own
            //                          bearer token; /events is an EventSource (SSE)
            //                          which cannot set an Authorization header
            //   /api/honeytoken/hit    attacker-facing decoy trip callback
            //   /api/assistant         SSE via SseEmitter - Spring re-dispatches the
            //                          async request to finalise the stream, and our
            //                          stateless JWT auth is not restored on that
            //                          async dispatch, so requiring auth here yields
            //                          an AccessDenied on completion. Keep it open.
            //   /ws                    browser WebSocket streams - the WebSocket API
            //                          cannot set an Authorization header, so these
            //                          cannot carry the JWT. They are instead gated by
            //                          a strict origin allowlist in WebSocketConfig
            //                          (only the SOC's own origin), which blocks
            //                          cross-site WS. Kept permitAll at the HTTP layer.
            //
            // NOTE: /api/upload/** and /pcap/** are NO LONGER public. The pcap
            // upload (incl. its status/result polling) and the capture-interface
            // listing are all driven by the browser via the JWT-bearing axios
            // client, so requiring auth does not change the UI flow - it just closes
            // the unauthenticated 2GB-upload / resource-exhaustion hole. A machine
            // sensor that pushes captures must authenticate (see span_sensor.py's
            // SENSOR_TOKEN hook); wiring that credential is part of the live-ingestion
            // work.
            .requestMatchers(
                "/error",
                "/api/health",          // unauthenticated liveness/readiness probe
                "/api/auth/**",
                "/api/honeypot/**",
                "/api/honeytoken/hit/**",
                "/api/assistant/**",
                "/ws/**"
            )
            .permitAll()
            // Read-only operational surfaces: any authenticated user (VIEWER and up).
            // Thanks to the implied-authority hierarchy (see Role#impliedAuthorities),
            // granting VIEWER covers OPERATOR/ANALYST/ADMIN too.
            .requestMatchers("/api/anomalies/**").hasRole("VIEWER")
            .requestMatchers("/api/assets/**").hasRole("VIEWER")
            .requestMatchers("/api/alerts/**").hasRole("VIEWER")
            // Executive Overview aggregate bundles asset + alert data, so gate it
            // at the same VIEWER level as its underlying sources.
            .requestMatchers("/api/executive/**").hasRole("VIEWER")
            // A user may always read (and manage) their own profile, even without
            // the ADMIN role that the rest of /api/users/** requires. This matcher
            // MUST come before the admin-only rule below.
            .requestMatchers("/api/users/me", "/api/users/me/**").authenticated()
            // All other user administration (list/create/update/delete/suspend/
            // role-change/unlock) is ADMIN only.
            .requestMatchers("/api/users/**").hasRole("ADMIN")
            // Outbound alert-notification config holds a sensitive webhook URL and
            // controls who gets paged, so it is ADMIN only (config + test + log).
            .requestMatchers("/api/alerting/**").hasRole("ADMIN")
            // Everything else (cases, decoy, deception, settings, research,
            // engage, threat-intel, compliance, conpot, honeytoken management,
            // ...) now requires an authenticated user. The frontend attaches the
            // JWT to every request via an axios interceptor.
            .anyRequest()
            .authenticated()
            .and()
            // Unauthenticated requests (missing / expired / invalid JWT) must
            // return 401, not Spring's default 403. The frontend's axios
            // interceptor refreshes the token or redirects to /login on 401;
            // a 403 was being swallowed, so an expired session showed up as a
            // silent "Could not load ... is the backend running?" instead. Role
            // denials for an authenticated user still fall through to 403.
            .exceptionHandling()
            .authenticationEntryPoint((request, response, authException) -> {
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                response.setContentType("application/json");
                response.getWriter().write(
                    "{\"status\":401,\"error\":\"Unauthorized\",\"path\":\"" + request.getRequestURI() + "\"}");
            })
            .and()
            .sessionManagement()
            .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
            .and()
            .authenticationProvider(authenticationProvider())
            .addFilterBefore(jwtAuthFilter, UsernamePasswordAuthenticationFilter.class)
            // Machine auth for the SPAN sensor on /api/upload/** - runs before the
            // JWT filter (which only sets auth when the context is empty, so a
            // sensor authenticated here is preserved).
            .addFilterBefore(sensorTokenAuthFilter, JwtAuthenticationFilter.class);

        return http.build();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(
            Arrays.stream(allowedOrigins.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList());
        configuration.setAllowedMethods(Arrays.asList("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        configuration.setAllowedHeaders(Arrays.asList("*"));
        configuration.setAllowCredentials(true);
        configuration.setMaxAge(3600L);
        
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", configuration);
        source.registerCorsConfiguration("/api/conpot/**", configuration);
        source.registerCorsConfiguration("/api/honeypot/**", configuration);
        source.registerCorsConfiguration("/pcap/**", configuration);
        source.registerCorsConfiguration("/ws/**", configuration);
        source.registerCorsConfiguration("/pcap/interfaces", configuration);
        source.registerCorsConfiguration("/pcap/pcap-interfaces", configuration);
        return source;
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    @Bean
    public AuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider authProvider = new DaoAuthenticationProvider();
        authProvider.setUserDetailsService(userDetailsService);
        authProvider.setPasswordEncoder(passwordEncoder());
        return authProvider;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
} 