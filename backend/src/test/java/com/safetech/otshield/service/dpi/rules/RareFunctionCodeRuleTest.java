package com.safetech.otshield.service.dpi.rules;

import com.safetech.otshield.dto.AnomalyDTO;
import com.safetech.otshield.model.Anomaly;
import com.safetech.otshield.model.DpiEvent;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link RareFunctionCodeRule}. The rule is a pure function
 * of (batch, ctx), so these run without Spring or a database.
 */
class RareFunctionCodeRuleTest {

    private final RareFunctionCodeRule rule = new RareFunctionCodeRule();

    private static DpiEvent evt(String protocol, String fc, String fn, String src, String dst) {
        return DpiEvent.builder()
                .protocol(protocol)
                .functionCode(fc)
                .functionName(fn)
                .sourceIp(src).sourcePort(50000)
                .destinationIp(dst).destinationPort(502)
                .eventTime(LocalDateTime.now())
                .build();
    }

    @Test
    void firstSeenFunctionCode_firesMedium() {
        // Empty histogram → historical count 0 → first-seen → MEDIUM.
        RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");
        DpiEvent e = evt("MODBUS", "0x64", "Unknown", "10.0.0.5", "10.0.0.6");

        List<AnomalyDTO> out = rule.evaluate(List.of(e), ctx);

        assertEquals(1, out.size());
        AnomalyDTO a = out.get(0);
        assertEquals(Anomaly.AnomalySeverity.MEDIUM, a.getSeverity());
        assertEquals(Anomaly.AnomalyType.PROTOCOL_ANOMALY, a.getAnomalyType());
        assertEquals("T0846", a.getMitreId());
        assertTrue(a.getIndicators().contains("rule:" + RareFunctionCodeRule.RULE_ID));
        assertTrue(a.getIndicators().contains("function_code:0x64"));
        assertTrue(a.getIndicators().contains("historical_count:0"));
        assertTrue(a.getIndicators().contains("pcap_session:sess-1"));
        assertTrue(a.getTitle().startsWith("New "));
    }

    @Test
    void historicallyRareFunctionCode_firesLow() {
        // Count 2 (< RARE_THRESHOLD 3, but > 0) → historically rare → LOW.
        String fcKey = RuleContext.fcKey("MODBUS", "0x64");
        RuleContext ctx = new RuleContext(Map.of(), Map.of(fcKey, 2L), "sess-1");
        DpiEvent e = evt("MODBUS", "0x64", "Unknown", "10.0.0.5", "10.0.0.6");

        List<AnomalyDTO> out = rule.evaluate(List.of(e), ctx);

        assertEquals(1, out.size());
        AnomalyDTO a = out.get(0);
        assertEquals(Anomaly.AnomalySeverity.LOW, a.getSeverity());
        assertTrue(a.getIndicators().contains("historical_count:2"));
        assertTrue(a.getTitle().startsWith("Rare "));
    }

    @Test
    void atOrAboveThreshold_doesNotFire() {
        // Count == RARE_THRESHOLD (3) is "not rare enough" → no anomaly.
        String fcKey = RuleContext.fcKey("MODBUS", "0x64");
        RuleContext ctx = new RuleContext(Map.of(), Map.of(fcKey, RareFunctionCodeRule.RARE_THRESHOLD), "sess-1");
        DpiEvent e = evt("MODBUS", "0x64", "Unknown", "10.0.0.5", "10.0.0.6");

        assertTrue(rule.evaluate(List.of(e), ctx).isEmpty());
    }

    @Test
    void blankFunctionCode_isSkipped() {
        RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");
        DpiEvent e = evt("MODBUS", "   ", "Unknown", "10.0.0.5", "10.0.0.6");

        assertTrue(rule.evaluate(List.of(e), ctx).isEmpty());
    }

    @Test
    void repeatedSameTuple_collapsesToOneAnomaly() {
        // Same (protocol, fc, src, dst) across two packets → one grouped anomaly.
        RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");
        DpiEvent e1 = evt("MODBUS", "0x64", "Unknown", "10.0.0.5", "10.0.0.6");
        DpiEvent e2 = evt("MODBUS", "0x64", "Unknown", "10.0.0.5", "10.0.0.6");

        List<AnomalyDTO> out = rule.evaluate(List.of(e1, e2), ctx);

        assertEquals(1, out.size());
    }
}
