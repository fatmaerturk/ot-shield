package com.safetech.otshield.controller;

import com.safetech.otshield.service.NIS2ComplianceService;
import com.safetech.otshield.service.compliance.Nis2PdfReportService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.HashMap;
import java.util.Map;

/**
 * NIS2 Directive (EU 2022/2555) compliance endpoints. Drives the
 * /compliance/nis2 frontend page.
 */
@RestController
@RequestMapping("/api/compliance/nis2")
public class NIS2ComplianceController {

    private final NIS2ComplianceService service;
    private final Nis2PdfReportService pdfService;

    public NIS2ComplianceController(NIS2ComplianceService service, Nis2PdfReportService pdfService) {
        this.service = service;
        this.pdfService = pdfService;
    }

    /** Downloadable PDF of the live posture - the artifact a CISO hands to a board/regulator. */
    @GetMapping("/report.pdf")
    public ResponseEntity<byte[]> reportPdf() {
        try {
            byte[] pdf = pdfService.generate();
            return ResponseEntity.ok()
                    .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_PDF_VALUE)
                    .header(HttpHeaders.CONTENT_DISPOSITION,
                            "attachment; filename=\"nis2-compliance-report.pdf\"")
                    .body(pdf);
        } catch (Exception e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).build();
        }
    }

    /** Full posture payload - drives the page. */
    @GetMapping("/posture")
    public ResponseEntity<Map<String, Object>> getPosture() {
        try {
            return ResponseEntity.ok(service.getPosture());
        } catch (Exception e) {
            Map<String, Object> err = new HashMap<>();
            err.put("error", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(err);
        }
    }

    /** Generate a NIS2 Article 23.4(a) early-warning report for one alert. */
    @GetMapping("/early-warning/{alertId}")
    public ResponseEntity<Map<String, Object>> earlyWarning(@PathVariable String alertId) {
        try {
            return ResponseEntity.ok(service.generateEarlyWarningReport(alertId));
        } catch (Exception e) {
            Map<String, Object> err = new HashMap<>();
            err.put("error", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(err);
        }
    }
}
