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
 * Unit tests for {@link WriteBurstRule}. The rule is a pure function
 * of (batch, ctx), so these run without Spring or a database.
 */
class WriteBurstRuleTest {

    private final WriteBurstRule rule = new WriteBurstRule();
    private final RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");

    private static DpiEvent write(String src, String dst, String register) {
        return DpiEvent.builder()
                .protocol("MODBUS")
                .functionCode("0x06").functionName("Write Single Register")
                .isWrite(true)
                .registerAddress(register)
                .sourceIp(src).sourcePort(46000)
                .destinationIp(dst).destinationPort(502)
                .eventTime(LocalDateTime.now())
                .build();
    }

    /** {@code n} write PDUs from one source to one target, cycling over 3 registers. */
    private static List<DpiEvent> burst(String src, String dst, int n) {
        List<DpiEvent> evs = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            evs.add(write(src, dst, "4000" + (i % 3)));
        }
        return evs;
    }

    @Test
    void burstAtThreshold_firesMedium() {
        // Exactly BURST_THRESHOLD (20) writes → fires, below 3x → MEDIUM.
        List<AnomalyDTO> out = rule.evaluate(burst("10.0.0.5", "10.0.1.4", WriteBurstRule.BURST_THRESHOLD), ctx);

        assertEquals(1, out.size());
        AnomalyDTO a = out.get(0);
        assertEquals(Anomaly.AnomalySeverity.MEDIUM, a.getSeverity());
        assertEquals(Anomaly.AnomalyType.VOLUME_ANOMALY, a.getAnomalyType());
        assertEquals("T0836", a.getMitreId());
        assertTrue(a.getIndicators().contains("rule:" + WriteBurstRule.RULE_ID));
        assertTrue(a.getIndicators().contains("source:10.0.0.5"));
        assertTrue(a.getIndicators().contains("target:10.0.1.4"));
        assertTrue(a.getIndicators().contains("write_count:" + WriteBurstRule.BURST_THRESHOLD));
        assertTrue(a.getIndicators().contains("distinct_registers:3"));
    }

    @Test
    void severeBurst_firesHigh() {
        // >= 3x threshold (60) writes → HIGH.
        int n = WriteBurstRule.BURST_THRESHOLD * 3;
        List<AnomalyDTO> out = rule.evaluate(burst("10.0.0.5", "10.0.1.4", n), ctx);

        assertEquals(1, out.size());
        assertEquals(Anomaly.AnomalySeverity.HIGH, out.get(0).getSeverity());
        assertTrue(out.get(0).getIndicators().contains("write_count:" + n));
    }

    @Test
    void belowThreshold_doesNotFire() {
        // BURST_THRESHOLD - 1 (19) writes → below threshold → no anomaly.
        List<AnomalyDTO> out = rule.evaluate(burst("10.0.0.5", "10.0.1.4", WriteBurstRule.BURST_THRESHOLD - 1), ctx);
        assertTrue(out.isEmpty());
    }

    @Test
    void nonWriteEvents_areIgnored() {
        // A flood of reads (isWrite not TRUE) must never trigger the write-burst rule.
        List<DpiEvent> reads = new ArrayList<>();
        for (int i = 0; i < WriteBurstRule.BURST_THRESHOLD * 3; i++) {
            reads.add(DpiEvent.builder()
                    .protocol("MODBUS")
                    .functionCode("0x03").functionName("Read Holding Registers")
                    .isWrite(false)
                    .sourceIp("10.0.0.5").destinationIp("10.0.1.4")
                    .eventTime(LocalDateTime.now())
                    .build());
        }
        assertTrue(rule.evaluate(reads, ctx).isEmpty());
    }
}
