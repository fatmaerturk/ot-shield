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
 * Unit tests for {@link ExternalToOtRule}. The rule is a pure function
 * of (batch, ctx), so these run without Spring or a database.
 */
class ExternalToOtRuleTest {

    private final ExternalToOtRule rule = new ExternalToOtRule();

    private static DpiEvent evt(String src, String dst) {
        return DpiEvent.builder()
                .protocol("MODBUS")
                .functionCode("0x03").functionName("Read Holding Registers")
                .sourceIp(src).sourcePort(44000)
                .destinationIp(dst).destinationPort(502)
                .eventTime(LocalDateTime.now())
                .build();
    }

    @Test
    void externalToPrivateOt_firesHigh() {
        // Public src → private dst with no known Purdue level → HIGH (not critical).
        RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");
        DpiEvent e = evt("8.8.8.8", "10.0.0.5");

        List<AnomalyDTO> out = rule.evaluate(List.of(e), ctx);

        assertEquals(1, out.size());
        AnomalyDTO a = out.get(0);
        assertEquals(Anomaly.AnomalySeverity.HIGH, a.getSeverity());
        assertEquals(Anomaly.AnomalyType.ACCESS_PATTERN, a.getAnomalyType());
        assertEquals("T0883", a.getMitreId());
        assertTrue(a.getIndicators().contains("rule:" + ExternalToOtRule.RULE_ID));
        assertTrue(a.getIndicators().contains("external_source:8.8.8.8"));
        // No Purdue level known → no dst_purdue indicator.
        assertFalse(a.getIndicators().stream().anyMatch(i -> i.startsWith("dst_purdue:")));
    }

    @Test
    void externalToLowLevelAsset_firesCritical() {
        // dst is a known Purdue L1 asset → critical (lvl <= 1).
        RuleContext ctx = new RuleContext(Map.of("10.0.1.4", 1), Map.of(), "sess-1");
        DpiEvent e = evt("8.8.8.8", "10.0.1.4");

        List<AnomalyDTO> out = rule.evaluate(List.of(e), ctx);

        assertEquals(1, out.size());
        AnomalyDTO a = out.get(0);
        assertEquals(Anomaly.AnomalySeverity.CRITICAL, a.getSeverity());
        assertTrue(a.getIndicators().contains("dst_purdue:L1"));
    }

    @Test
    void externalToHigherLevelAsset_firesHighNotCritical() {
        // Purdue L2 (> 1) → not critical → HIGH. Boundary of the critical escalation.
        RuleContext ctx = new RuleContext(Map.of("10.0.2.7", 2), Map.of(), "sess-1");
        DpiEvent e = evt("8.8.8.8", "10.0.2.7");

        List<AnomalyDTO> out = rule.evaluate(List.of(e), ctx);

        assertEquals(1, out.size());
        assertEquals(Anomaly.AnomalySeverity.HIGH, out.get(0).getSeverity());
        assertTrue(out.get(0).getIndicators().contains("dst_purdue:L2"));
    }

    @Test
    void privateToPrivate_doesNotFire() {
        // Internal → internal is normal OT traffic; source is not external.
        RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");
        DpiEvent e = evt("10.0.0.9", "10.0.0.5");

        assertTrue(rule.evaluate(List.of(e), ctx).isEmpty());
    }

    @Test
    void externalToExternalUnknown_doesNotFire() {
        // Public src → public dst that is not a known asset → dst is not OT.
        RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");
        DpiEvent e = evt("8.8.8.8", "1.1.1.1");

        assertTrue(rule.evaluate(List.of(e), ctx).isEmpty());
    }
}
