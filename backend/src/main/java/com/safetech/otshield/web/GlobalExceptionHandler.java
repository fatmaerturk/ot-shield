package com.safetech.otshield.web;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Global exception handler for all REST controllers. Produces a consistent JSON
 * error body and, crucially, never leaks a stack trace or internal message to
 * the client on an unexpected failure (the real cause is logged server-side).
 *
 * <p>Extends {@link ResponseEntityExceptionHandler} so Spring MVC framework
 * exceptions (405 method-not-supported, 415 unsupported-media-type, 400
 * unreadable-body, validation, {@code ResponseStatusException}, …) keep their
 * correct status codes - our catch-all below only fires for genuinely unmapped
 * exceptions, which it logs and reports as a generic 500.
 *
 * <p>It only handles exceptions that propagate OUT of a controller. Controllers
 * that build their own error ResponseEntity are unaffected, and Spring Security
 * auth failures (thrown in the filter chain, before the controller) keep their
 * existing 401/403 handling.
 */
@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    /** Bad request bodies / illegal arguments surfaced by controllers -> 400. */
    @ExceptionHandler({IllegalArgumentException.class, IllegalStateException.class})
    public ResponseEntity<Map<String, Object>> handleBadRequest(RuntimeException ex, HttpServletRequest req) {
        return build(HttpStatus.BAD_REQUEST, ex.getMessage(), req);
    }

    /** Oversized upload -> 413 instead of a raw 500. */
    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<Map<String, Object>> handleUploadSize(
            MaxUploadSizeExceededException ex, HttpServletRequest req) {
        return build(HttpStatus.PAYLOAD_TOO_LARGE, "Uploaded file exceeds the maximum allowed size.", req);
    }

    /** Anything else is unexpected: log the real cause, return a generic 500. */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleUnexpected(Exception ex, HttpServletRequest req) {
        log.error("Unhandled exception on {} {}", req.getMethod(), req.getRequestURI(), ex);
        return build(HttpStatus.INTERNAL_SERVER_ERROR,
                "An unexpected error occurred. Please try again or contact support.", req);
    }

    private ResponseEntity<Map<String, Object>> build(HttpStatus status, String message, HttpServletRequest req) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("timestamp", Instant.now().toString());
        body.put("status", status.value());
        body.put("error", status.getReasonPhrase());
        body.put("message", message == null ? status.getReasonPhrase() : message);
        body.put("path", req.getRequestURI());
        return ResponseEntity.status(status).body(body);
    }
}
