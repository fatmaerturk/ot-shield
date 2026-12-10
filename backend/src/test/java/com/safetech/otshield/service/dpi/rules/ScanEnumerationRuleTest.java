package com.safetech.otshield.service.dpi.rules;

import com.safetech.otshield.dto.AnomalyDTO;
import com.safetech.otshield.model.Anomaly;
import com.safetech.otshield.model.DpiEvent;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link ScanEnumerationRule}. The rule is a pure function
 * of (batch, ctx), so these run without Spring or a database.
 */
class ScanEnumerationRuleTest {

    private final ScanEnumerationRule rule = new ScanEnumerationRule();
    private final RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");

    /** One MODBUS event from {@code src} to {@code dst}. */
    private static DpiEvent evt(String src, String dst) {
        return DpiEvent.builder()
                .protocol("MODBUS")
                .functionCode("0x03").functionName("Read Holding Registers")
                .sourceIp(src).sourcePort(45000)
                .destinationIp(dst).destinationPort(502)
                .eventTime(LocalDateTime.now())
                .build();
    }

    /** Build {@code n} events from one source fanning out to n distinct destinations. */
    private static List<DpiEvent> fanOut(String src, int n) {
        List<DpiEvent> evs = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            evs.add(evt(src, "10.0.9." + i));
        }
        return evs;
    }

    @Test
    void fanOutAtThreshold_firesMedium() {
        // Exactly SCAN_THRESHOLD (8) distinct targets → fires, below 2x → MEDIUM.
        List<AnomalyDTO> out = rule.evaluate(fanOut("10.0.0.5", ScanEnumerationRule.SCAN_THRESHOLD), ctx);

        assertEquals(1, out.size());
        AnomalyDTO a = out.get(0);
        assertEquals(Anomaly.AnomalySeverity.MEDIUM, a.getSeverity());
        assertEquals(Anomaly.AnomalyType.COMMUNICATION_PATTERN, a.getAnomalyType());
        assertEquals("T0846", a.getMitreId());
        assertEquals("10.0.0.5", a.getSourceIp());
        assertTrue(a.getIndicators().contains("rule:" + ScanEnumerationRule.RULE_ID));
        assertTrue(a.getIndicators().contains("scanner:10.0.0.5"));
        assertTrue(a.getIndicators().contains("distinct_targets:" + ScanEnumerationRule.SCAN_THRESHOLD));
    }

    @Test
    void largeFanOut_firesHigh() {
        // >= 2x threshold (16) distinct targets → HIGH.
        int n = ScanEnumerationRule.SCAN_THRESHOLD * 2;
        List<AnomalyDTO> out = rule.evaluate(fanOut("10.0.0.5", n), ctx);

        assertEquals(1, out.size());
        assertEquals(Anomaly.AnomalySeverity.HIGH, out.get(0).getSeverity());
        assertTrue(out.get(0).getIndicators().contains("distinct_targets:" + n));
    }

    @Test
    void belowThreshold_doesNotFire() {
        // SCAN_THRESHOLD - 1 (7) distinct targets → below threshold → no anomaly.
        List<AnomalyDTO> out = rule.evaluate(fanOut("10.0.0.5", ScanEnumerationRule.SCAN_THRESHOLD - 1), ctx);
        assertTrue(out.isEmpty());
    }

    @Test
    void manyPacketsFewDistinctTargets_doesNotFire() {
        // Lots of traffic but only 2 distinct destinations → distinct-count, not packet-count.
        List<DpiEvent> evs = new ArrayList<>();
        for (int i = 0; i < 50; i++) {
            evs.add(evt("10.0.0.5", i % 2 == 0 ? "10.0.0.6" : "10.0.0.7"));
        }
        assertTrue(rule.evaluate(evs, ctx).isEmpty());
    }
}
