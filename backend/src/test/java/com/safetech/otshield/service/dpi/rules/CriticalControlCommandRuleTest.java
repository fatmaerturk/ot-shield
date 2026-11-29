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
 * Unit tests for {@link CriticalControlCommandRule}. The rule is a pure function
 * of (batch, ctx), so these run without Spring or a database.
 */
class CriticalControlCommandRuleTest {

    private final CriticalControlCommandRule rule = new CriticalControlCommandRule();
    private final RuleContext ctx = new RuleContext(Map.of(), Map.of(), "sess-1");

    private static DpiEvent evt(String protocol, String fc, String fn,
                                String src, int sp, String dst, int dp) {
        return DpiEvent.builder()
                .protocol(protocol)
                .functionCode(fc)
                .functionName(fn)
                .sourceIp(src).sourcePort(sp)
                .destinationIp(dst).destinationPort(dp)
                .eventTime(LocalDateTime.now())
                .build();
    }

    @Test
    void dnp3ColdRestart_firesCritical() {
        DpiEvent e = evt("DNP3", "0x0D", "Cold Restart", "10.0.3.5", 51000, "10.0.0.12", 20000);
        List<AnomalyDTO> out = rule.evaluate(List.of(e), ctx);

        assertEquals(1, out.size());
        AnomalyDTO a = out.get(0);
        assertEquals(Anomaly.AnomalySeverity.CRITICAL, a.getSeverity());
        assertEquals("T0816", a.getMitreId());
        assertTrue(a.getIndicators().contains("rule:" + CriticalControlCommandRule.RULE_ID));
        assertTrue(a.getIndicators().contains("command_class:Device restart"));
    }

    @Test
    void s7PlcStop_firesCritical() {
        DpiEvent e = evt("S7COMM", "0x29", "PLC Stop", "10.0.2.9", 50200, "10.0.1.4", 102);
        List<AnomalyDTO> out = rule.evaluate(List.of(e), ctx);

        assertEquals(1, out.size());
        assertEquals(Anomaly.AnomalySeverity.CRITICAL, out.get(0).getSeverity());
        assertEquals("T0813", out.get(0).getMitreId());
    }

    @Test
    void dnp3DisableUnsolicited_firesHigh() {
        DpiEvent e = evt("DNP3", "0x15", "Disable Unsolicited", "10.0.3.5", 51000, "10.0.0.12", 20000);
        List<AnomalyDTO> out = rule.evaluate(List.of(e), ctx);

        assertEquals(1, out.size());
        assertEquals(Anomaly.AnomalySeverity.HIGH, out.get(0).getSeverity());
        assertEquals("T0804", out.get(0).getMitreId());
    }

    @Test
    void bacnetReinitialize_firesCritical() {
        DpiEvent e = evt("BACNET", "0x14", "Reinitialize Device", "10.0.5.1", 47900, "10.0.2.2", 47808);
        List<AnomalyDTO> out = rule.evaluate(List.of(e), ctx);

        assertEquals(1, out.size());
        assertEquals(Anomaly.AnomalySeverity.CRITICAL, out.get(0).getSeverity());
    }

    @Test
    void benignRead_doesNotFire() {
        DpiEvent e = evt("MODBUS", "0x03", "Read Holding Registers", "10.0.2.9", 50200, "10.0.1.4", 502);
        assertTrue(rule.evaluate(List.of(e), ctx).isEmpty());
    }

    @Test
    void dnp3ResponseFunctionCode_doesNotFire() {
        // fc 0x81 "Response" must never be classified as a command.
        DpiEvent e = evt("DNP3", "0x81", "Response", "10.0.0.12", 20000, "10.0.3.5", 51000);
        assertTrue(rule.evaluate(List.of(e), ctx).isEmpty());
    }

    @Test
    void echoedResponseFromServerPort_isSkipped() {
        // PLC (port 102) replying with the same "PLC Stop" name must not re-fire.
        DpiEvent response = evt("S7COMM", "0x29", "PLC Stop", "10.0.1.4", 102, "10.0.2.9", 50200);
        assertTrue(rule.evaluate(List.of(response), ctx).isEmpty());
    }

    @Test
    void repeatedSameCommand_collapsesToOneAnomaly() {
        DpiEvent e1 = evt("DNP3", "0x0D", "Cold Restart", "10.0.3.5", 51000, "10.0.0.12", 20000);
        DpiEvent e2 = evt("DNP3", "0x0D", "Cold Restart", "10.0.3.5", 51001, "10.0.0.12", 20000);
        List<AnomalyDTO> out = rule.evaluate(List.of(e1, e2), ctx);

        assertEquals(1, out.size());
        assertTrue(out.get(0).getIndicators().contains("command_count:2"));
    }

    @Test
    void errorResponse_isSkipped() {
        DpiEvent e = DpiEvent.builder()
                .protocol("DNP3").functionCode("0x0D").functionName("Cold Restart")
                .sourceIp("10.0.3.5").sourcePort(51000)
                .destinationIp("10.0.0.12").destinationPort(20000)
                .isException(true)
                .eventTime(LocalDateTime.now()).build();
        assertTrue(rule.evaluate(List.of(e), ctx).isEmpty());
    }
}
