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
 * Unit tests for {@link UnauthorizedWriteRule}. Pure function of (batch, ctx);
 * Purdue levels are supplied through the {@link RuleContext}.
 */
class UnauthorizedWriteRuleTest {

    private final UnauthorizedWriteRule rule = new UnauthorizedWriteRule();

    // L3 enterprise host, L2 SCADA, L1 PLC, L0 field device.
    private final RuleContext ctx = new RuleContext(Map.of(
            "10.0.3.5", 3,
            "10.0.2.9", 2,
            "10.0.1.4", 1,
            "10.0.0.12", 0), Map.of(), "sess-1");

    private static DpiEvent write(String src, String dst) {
        return DpiEvent.builder()
                .protocol("MODBUS")
                .functionCode("0x06").functionName("Write Single Register")
                .sourceIp(src).sourcePort(50000)
                .destinationIp(dst).destinationPort(502)
                .isWrite(true)
                .eventTime(LocalDateTime.now())
                .build();
    }

    @Test
    void itToOtWrite_firesCritical() {
        // L3 -> L0: both the (src>=3 && dst<=1) and delta>=2 critical conditions hold.
        List<AnomalyDTO> out = rule.evaluate(List.of(write("10.0.3.5", "10.0.0.12")), ctx);

        assertEquals(1, out.size());
        AnomalyDTO a = out.get(0);
        assertEquals(Anomaly.AnomalySeverity.CRITICAL, a.getSeverity());
        assertEquals("T0855", a.getMitreId());
        assertTrue(a.getIndicators().contains("rule:" + UnauthorizedWriteRule.RULE_ID));
        assertTrue(a.getIndicators().contains("src_level:L3"));
        assertTrue(a.getIndicators().contains("dst_level:L0"));
    }

    @Test
    void singleBoundaryDownwardWrite_firesHigh() {
        // L2 -> L1: one zone crossing, not reaching OT from IT -> HIGH.
        List<AnomalyDTO> out = rule.evaluate(List.of(write("10.0.2.9", "10.0.1.4")), ctx);

        assertEquals(1, out.size());
        assertEquals(Anomaly.AnomalySeverity.HIGH, out.get(0).getSeverity());
    }

    @Test
    void sameLevelWrite_doesNotFire() {
        RuleContext peers = new RuleContext(Map.of("10.0.2.9", 2, "10.0.2.10", 2), Map.of(), "s");
        assertTrue(rule.evaluate(List.of(write("10.0.2.9", "10.0.2.10")), peers).isEmpty());
    }

    @Test
    void upwardWrite_doesNotFire() {
        assertTrue(rule.evaluate(List.of(write("10.0.1.4", "10.0.2.9")), ctx).isEmpty());
    }

    @Test
    void unknownPurdueLevel_doesNotFire() {
        // Source IP is not a registered asset -> cannot judge -> skip.
        assertTrue(rule.evaluate(List.of(write("203.0.113.9", "10.0.0.12")), ctx).isEmpty());
    }

    @Test
    void readOnlyPdu_doesNotFire() {
        DpiEvent read = DpiEvent.builder()
                .protocol("MODBUS").functionCode("0x03").functionName("Read Holding Registers")
                .sourceIp("10.0.3.5").sourcePort(50000)
                .destinationIp("10.0.0.12").destinationPort(502)
                .isWrite(false)
                .eventTime(LocalDateTime.now()).build();
        assertTrue(rule.evaluate(List.of(read), ctx).isEmpty());
    }

    @Test
    void repeatedWrites_collapseToOneWithCount() {
        List<AnomalyDTO> out = rule.evaluate(List.of(
                write("10.0.3.5", "10.0.0.12"),
                write("10.0.3.5", "10.0.0.12"),
                write("10.0.3.5", "10.0.0.12")), ctx);

        assertEquals(1, out.size());
        assertTrue(out.get(0).getIndicators().contains("write_count:3"));
    }
}
