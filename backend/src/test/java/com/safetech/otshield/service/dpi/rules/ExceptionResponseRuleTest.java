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
 * Unit tests for {@link ExceptionResponseRule}. Pure function of (batch, ctx) -
 * no Spring, no database.
 */
class ExceptionResponseRuleTest {

    private final ExceptionResponseRule rule = new ExceptionResponseRule();
    private final RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");

    private static DpiEvent exc(String src, String dst, String fc) {
        return DpiEvent.builder()
                .protocol("MODBUS")
                .functionCode(fc)
                .functionName("Illegal Data Address")
                .sourceIp(src).sourcePort(50000)
                .destinationIp(dst).destinationPort(502)
                .isException(true)
                .eventTime(LocalDateTime.now())
                .build();
    }

    @Test
    void singleException_firesLow() {
        List<AnomalyDTO> out = rule.evaluate(List.of(exc("10.0.3.5", "10.0.0.12", "0x83")), ctx);

        assertEquals(1, out.size());
        AnomalyDTO a = out.get(0);
        assertEquals(Anomaly.AnomalySeverity.LOW, a.getSeverity());
        assertEquals("T0846", a.getMitreId());
        assertTrue(a.getIndicators().contains("rule:" + ExceptionResponseRule.RULE_ID));
        assertTrue(a.getIndicators().contains("exception_count:1"));
    }

    @Test
    void burstAtThreshold_escalatesToMedium() {
        List<DpiEvent> batch = new ArrayList<>();
        for (int i = 0; i < ExceptionResponseRule.BURST_THRESHOLD; i++) {
            batch.add(exc("10.0.3.5", "10.0.0.12", "0x83"));
        }
        List<AnomalyDTO> out = rule.evaluate(batch, ctx);

        assertEquals(1, out.size(), "same src->dst collapses to one anomaly");
        assertEquals(Anomaly.AnomalySeverity.MEDIUM, out.get(0).getSeverity());
        assertTrue(out.get(0).getIndicators().contains("exception_count:" + ExceptionResponseRule.BURST_THRESHOLD));
    }

    @Test
    void distinctPairs_produceSeparateAnomalies() {
        List<AnomalyDTO> out = rule.evaluate(List.of(
                exc("10.0.3.5", "10.0.0.12", "0x83"),
                exc("10.0.3.6", "10.0.0.13", "0x82")), ctx);
        assertEquals(2, out.size());
    }

    @Test
    void nonExceptionEvents_doNotFire() {
        DpiEvent ok = DpiEvent.builder()
                .protocol("MODBUS").functionCode("0x03").functionName("Read Holding Registers")
                .sourceIp("10.0.3.5").sourcePort(50000)
                .destinationIp("10.0.0.12").destinationPort(502)
                .isException(false)
                .eventTime(LocalDateTime.now()).build();
        assertTrue(rule.evaluate(List.of(ok), ctx).isEmpty());
    }

    @Test
    void emptyBatch_returnsEmpty() {
        assertTrue(rule.evaluate(List.of(), ctx).isEmpty());
    }
}
