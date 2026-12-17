package com.safetech.otshield.config;

import com.safetech.otshield.service.decoy.DecoyService;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

import java.io.IOException;
import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Phase-by-phase timing for {@code /api/decoy/**} requests (diagnostic, 2026-12-17).
 *
 * <p>Warm Decoy page calls took 130-256ms even for endpoints that only read
 * in-memory maps ({@code /instances}, {@code /stats}), so the time is not in
 * their own logic. This splits each request into the phases it passes through,
 * stamped by {@link RequestTimingFilter} (outermost), this interceptor and the
 * response-body advice below:
 *
 * <pre>
 *  filter entry --pre--> preHandle --handler--> beforeBodyWrite --serialize--> postHandle --post--> filter exit
 * </pre>
 * <ul>
 *   <li><b>pre</b>: servlet filters incl. Spring Security / auth, dispatch, handler lookup</li>
 *   <li><b>handler</b>: the controller method itself (service work)</li>
 *   <li><b>serialize</b>: Jackson writing the response body</li>
 *   <li><b>post</b>: interceptors' tail + flushing the response</li>
 * </ul>
 * plus uncompressed response bytes, JVM GC time that overlapped the request,
 * how many decoy requests were in flight at once, and whether the 60s decoy
 * fabric rebuild was running. One {@code DECOY TIMING} line per request taking
 * &ge; {@value #LOG_MS}ms. Read-only: responses are not altered.
 */
@Slf4j
public final class DecoyRequestTiming {

    static final String T0 = "otshield.decoy.t0";
    static final String T_PRE = "otshield.decoy.tPre";
    static final String T_BODY = "otshield.decoy.tBody";
    static final String T_POST = "otshield.decoy.tPost";
    static final String GC0 = "otshield.decoy.gc0";
    static final String INFLIGHT = "otshield.decoy.inflight";
    static final String REBUILD0 = "otshield.decoy.rebuild0";
    static final long LOG_MS = 100;

    private static final AtomicInteger inFlight = new AtomicInteger();

    private DecoyRequestTiming() {}

    static boolean applies(HttpServletRequest req) {
        String uri = req.getRequestURI();
        return uri != null && uri.startsWith("/api/decoy/");
    }

    static long gcMillis() {
        long sum = 0;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            long t = gc.getCollectionTime();
            if (t > 0) sum += t;
        }
        return sum;
    }

    /** Called by RequestTimingFilter on entry. */
    static void begin(HttpServletRequest req, long t0, DecoyService decoy) {
        req.setAttribute(T0, t0);
        req.setAttribute(GC0, gcMillis());
        req.setAttribute(INFLIGHT, inFlight.incrementAndGet());
        req.setAttribute(REBUILD0, decoy != null && decoy.isRebuilding());
    }

    /** Called by RequestTimingFilter on exit. */
    static void end(HttpServletRequest req, HttpServletResponse res, long t5,
                    String key, long bytes, DecoyService decoy) {
        inFlight.decrementAndGet();
        Long t0 = (Long) req.getAttribute(T0);
        if (t0 == null) return;
        long total = ms(t5 - t0);
        if (total < LOG_MS) return;
        Long tPre = (Long) req.getAttribute(T_PRE);
        Long tBody = (Long) req.getAttribute(T_BODY);
        Long tPost = (Long) req.getAttribute(T_POST);
        long gc = gcMillis() - (Long) req.getAttribute(GC0);
        boolean rebuild = Boolean.TRUE.equals(req.getAttribute(REBUILD0))
                || (decoy != null && decoy.isRebuilding());
        log.info("DECOY TIMING {} total={}ms pre={} handler={} serialize={} post={} bytes={} gcMs={} inFlight={} fabricRebuild={} (last took {}ms) status={}",
                key, total,
                span(t0, tPre), span(tPre, tBody), span(tBody, tPost), span(tPost, t5),
                bytes, gc, req.getAttribute(INFLIGHT), rebuild ? "running" : "idle",
                decoy == null ? -1 : decoy.getLastRebuildMs(), res.getStatus());
    }

    private static long ms(long nanos) { return nanos / 1_000_000; }

    private static String span(Long from, Long to) {
        return (from == null || to == null) ? "n/a" : ms(to - from) + "ms";
    }

    /** preHandle / postHandle stamps; registered for /api/decoy/** in WebConfig. */
    public static class Interceptor implements HandlerInterceptor {
        @Override
        public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) {
            if (req.getAttribute(T0) != null) req.setAttribute(T_PRE, System.nanoTime());
            return true;
        }

        @Override
        public void postHandle(HttpServletRequest req, HttpServletResponse res, Object handler,
                               org.springframework.web.servlet.ModelAndView mav) {
            if (req.getAttribute(T0) != null) req.setAttribute(T_POST, System.nanoTime());
        }
    }

    /** Stamps the moment the controller returned, just before Jackson writes the body. */
    @ControllerAdvice
    public static class BodyStamp implements ResponseBodyAdvice<Object> {
        @Override
        public boolean supports(MethodParameter returnType,
                                Class<? extends HttpMessageConverter<?>> converterType) {
            return true;
        }

        @Override
        public Object beforeBodyWrite(Object body, MethodParameter returnType, MediaType contentType,
                                      Class<? extends HttpMessageConverter<?>> converterType,
                                      ServerHttpRequest request, ServerHttpResponse response) {
            if (request instanceof ServletServerHttpRequest sr) {
                HttpServletRequest req = sr.getServletRequest();
                if (req.getAttribute(T0) != null && req.getAttribute(T_BODY) == null) {
                    req.setAttribute(T_BODY, System.nanoTime());
                }
            }
            return body;
        }
    }

    /** Counts body bytes written (pre-compression) without buffering them. */
    static final class CountingResponse extends HttpServletResponseWrapper {
        private long count;
        private ServletOutputStream out;

        CountingResponse(HttpServletResponse res) { super(res); }

        long bytes() { return count; }

        @Override
        public ServletOutputStream getOutputStream() throws IOException {
            if (out == null) {
                ServletOutputStream inner = super.getOutputStream();
                out = new ServletOutputStream() {
                    @Override public void write(int b) throws IOException { inner.write(b); count++; }
                    @Override public void write(byte[] b, int off, int len) throws IOException {
                        inner.write(b, off, len); count += len;
                    }
                    @Override public void flush() throws IOException { inner.flush(); }
                    @Override public void close() throws IOException { inner.close(); }
                    @Override public boolean isReady() { return inner.isReady(); }
                    @Override public void setWriteListener(WriteListener l) { inner.setWriteListener(l); }
                };
            }
            return out;
        }
    }

    /** Lazy holder so the filter (created early) doesn't force DecoyService init. */
    static DecoyService resolve(ObjectProvider<DecoyService> p) {
        try { return p == null ? null : p.getIfAvailable(); } catch (Exception e) { return null; }
    }
}
