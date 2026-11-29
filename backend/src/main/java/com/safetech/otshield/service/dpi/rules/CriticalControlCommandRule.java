package com.safetech.otshield.service.dpi.rules;

import com.safetech.otshield.dto.AnomalyDTO;
import com.safetech.otshield.model.Anomaly;
import com.safetech.otshield.model.DpiEvent;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Protocol-specific rule that flags <i>destructive device-lifecycle commands</i>
 * - the small set of ICS application functions that halt, restart, re-initialise
 * or blind a controller/outstation. Unlike the generic write / rare-code /
 * exception rules, this one fires on the <b>semantics</b> of the command itself:
 * a DNP3 Cold Restart, an S7 PLC Stop or a BACnet ReinitializeDevice is
 * operationally dangerous even when it comes from an on-zone host that has issued
 * it before (so {@link RareFunctionCodeRule} stays quiet) and even when it does
 * not cross a Purdue boundary (so {@link UnauthorizedWriteRule} stays quiet).
 *
 * <p>Detection is keyed purely on fields the dissectors already produce
 * ({@code protocol} + the decoded {@code function_name}/{@code function_code}),
 * so nothing is fabricated - if a dissector did not name the command, the rule
 * simply does not fire. Only request-direction PDUs are considered; a response
 * echoing the command name does not re-raise the anomaly.
 *
 * <p>Severity:
 * <ul>
 *   <li><b>CRITICAL</b> - process-halting / state-destroying: restart, stop,
 *       re-initialise (loss of control / loss of view).</li>
 *   <li><b>HIGH</b> - availability / reporting impact: disable unsolicited
 *       reporting, device communication control.</li>
 * </ul>
 *
 * <p>MITRE ATT&amp;CK for ICS: {@code T0816 - Device Restart/Shutdown},
 * {@code T0813 - Denial of Control}, {@code T0804 - Block Reporting Message}.
 */
@Component
@Slf4j
public class CriticalControlCommandRule implements DpiAnomalyRule {

    public static final String RULE_ID = "dpi.critical_control_command";

    /** One destructive command class, with its severity and MITRE mapping. */
    private static final class Cmd {
        final String label;
        final Anomaly.AnomalySeverity severity;
        final String mitreId;
        final String mitreTactic;
        final String mitreTechnique;
        final String impact;
        Cmd(String label, Anomaly.AnomalySeverity severity, String mitreId,
            String mitreTactic, String mitreTechnique, String impact) {
            this.label = label;
            this.severity = severity;
            this.mitreId = mitreId;
            this.mitreTactic = mitreTactic;
            this.mitreTechnique = mitreTechnique;
            this.impact = impact;
        }
    }

    private static final Cmd DEVICE_RESTART = new Cmd(
            "Device restart", Anomaly.AnomalySeverity.CRITICAL,
            "T0816", "Inhibit Response Function", "Device Restart/Shutdown",
            "forces the controller/outstation to reboot, dropping its process image and interrupting control.");
    private static final Cmd PROCESS_STOP = new Cmd(
            "Controller stop", Anomaly.AnomalySeverity.CRITICAL,
            "T0813", "Inhibit Response Function", "Denial of Control",
            "halts the controller's program execution, stopping active process control.");
    private static final Cmd REINIT = new Cmd(
            "Device re-initialisation", Anomaly.AnomalySeverity.CRITICAL,
            "T0816", "Inhibit Response Function", "Device Restart/Shutdown",
            "re-initialises device data/application state, discarding current configuration or runtime data.");
    private static final Cmd BLOCK_REPORTING = new Cmd(
            "Reporting disabled", Anomaly.AnomalySeverity.HIGH,
            "T0804", "Inhibit Response Function", "Block Reporting Message",
            "disables spontaneous/unsolicited reporting, blinding the master to field events.");
    private static final Cmd COMM_CONTROL = new Cmd(
            "Device communication control", Anomaly.AnomalySeverity.HIGH,
            "T0804", "Inhibit Response Function", "Block Reporting Message",
            "can suspend or restrict the device's ability to communicate, cutting it off from the SCADA master.");

    @Override
    public String ruleId() {
        return RULE_ID;
    }

    @Override
    public List<AnomalyDTO> evaluate(List<DpiEvent> batch, RuleContext ctx) {
        if (batch == null || batch.isEmpty()) return List.of();

        // Group by (src, dst, protocol, command-class) so repeated issuance of
        // the same destructive command on one conduit collapses into a single
        // anomaly with a count.
        Map<String, List<DpiEvent>> groups = new HashMap<>();
        Map<String, Cmd> groupCmd = new HashMap<>();
        for (DpiEvent ev : batch) {
            // A response that merely echoes the command name must not re-fire;
            // responses carry nothing an operator issued.
            if (isResponse(ev)) continue;
            Cmd cmd = classify(ev.getProtocol(), ev.getFunctionName(), ev.getFunctionCode());
            if (cmd == null) continue;
            if (ev.getSourceIp() == null || ev.getDestinationIp() == null) continue;
            String key = ev.getSourceIp() + "->" + ev.getDestinationIp()
                    + "|" + safe(ev.getProtocol()) + "|" + cmd.label;
            groups.computeIfAbsent(key, k -> new ArrayList<>()).add(ev);
            groupCmd.putIfAbsent(key, cmd);
        }

        List<AnomalyDTO> results = new ArrayList<>();
        for (Map.Entry<String, List<DpiEvent>> entry : groups.entrySet()) {
            List<DpiEvent> events = entry.getValue();
            DpiEvent first = events.get(0);
            Cmd cmd = groupCmd.get(entry.getKey());
            int count = events.size();

            // A known destination level, if any, lets us annotate the target
            // zone (purely informational - the rule fires regardless).
            Integer dstLvl = ctx.purdueLevelOf(first.getDestinationIp());

            StringBuilder evidence = new StringBuilder();
            evidence.append(count).append(" ").append(safe(first.getProtocol()))
                    .append(" ").append(cmd.label.toLowerCase(Locale.ROOT))
                    .append(" command(s) from ").append(first.getSourceIp())
                    .append(" to ").append(first.getDestinationIp())
                    .append(dstLvl != null ? " (Purdue L" + dstLvl + ")" : "")
                    .append(".\nCommand: ").append(safe(first.getFunctionName()))
                    .append(" [").append(safe(first.getFunctionCode())).append("] - ")
                    .append(cmd.impact);

            List<String> indicators = new ArrayList<>();
            indicators.add("rule:" + RULE_ID);
            indicators.add("protocol:" + safe(first.getProtocol()));
            if (first.getFunctionCode() != null) indicators.add("function_code:" + first.getFunctionCode());
            if (first.getFunctionName() != null) indicators.add("function_name:" + first.getFunctionName());
            indicators.add("command_class:" + cmd.label);
            indicators.add("command_count:" + count);
            if (dstLvl != null) indicators.add("dst_level:L" + dstLvl);
            if (ctx.getPcapSessionId() != null) indicators.add("pcap_session:" + ctx.getPcapSessionId());

            AnomalyDTO dto = AnomalyDTO.builder()
                    .title(safe(first.getProtocol()) + " " + cmd.label.toLowerCase(Locale.ROOT)
                            + " command (" + safe(first.getFunctionName()) + ")")
                    .description(first.getSourceIp() + " issued a " + safe(first.getProtocol())
                            + " \"" + safe(first.getFunctionName()) + "\" command to "
                            + first.getDestinationIp() + ", which " + cmd.impact
                            + " This is a high-impact control action and is rarely legitimate "
                            + "outside a planned maintenance window.")
                    .anomalyType(Anomaly.AnomalyType.PROTOCOL_VIOLATION)
                    .severity(cmd.severity)
                    .status(Anomaly.AnomalyStatus.DETECTED)
                    .sourceIp(first.getSourceIp())
                    .destinationIp(first.getDestinationIp())
                    .sourcePort(first.getSourcePort())
                    .destinationPort(first.getDestinationPort())
                    .protocol(first.getProtocol())
                    .purdueLevel(dstLvl != null ? "L" + dstLvl : null)
                    .evidence(evidence.toString())
                    .mitigationSteps("Confirm whether a maintenance window authorised this command. If not, isolate the source host, verify the target device recovered to a safe state, and block the control function at the OT firewall / data diode.")
                    .recommendations("Allowlist destructive lifecycle commands (restart/stop/reinitialise/disable-reporting) to named engineering stations and planned windows only; alert immediately on any out-of-window occurrence.")
                    .confidenceScore(0.9)
                    .riskScore(cmd.severity == Anomaly.AnomalySeverity.CRITICAL ? 92.0 : 72.0)
                    .mitreTactic(cmd.mitreTactic)
                    .mitreTechnique(cmd.mitreTechnique)
                    .mitreId(cmd.mitreId)
                    .indicators(indicators)
                    .detectedAt(first.getEventTime() != null ? first.getEventTime() : LocalDateTime.now())
                    .isActive(true)
                    .createdBy("dpi-engine")
                    .build();
            results.add(dto);
        }

        if (!results.isEmpty()) {
            log.info("[{}] produced {} anomaly(ies)", RULE_ID, results.size());
        }
        return results;
    }

    /**
     * Map a decoded PDU to a destructive command class, or {@code null} when it
     * is not one. Matching is on the human-readable function name the dissector
     * produced (lower-cased, substring) with a few protocol-specific function
     * codes as a fallback. Keyword matching is deliberately conservative: these
     * phrases only ever appear as ICS lifecycle function labels.
     */
    private static Cmd classify(String protocol, String functionName, String functionCode) {
        String n = functionName == null ? "" : functionName.toLowerCase(Locale.ROOT);
        String p = protocol == null ? "" : protocol.toUpperCase(Locale.ROOT);

        // Restart / reboot (DNP3 Cold/Warm Restart, generic "restart").
        if (n.contains("cold restart") || n.contains("warm restart")
                || (n.contains("restart") && !n.contains("no restart"))
                || n.contains("reboot")) {
            return DEVICE_RESTART;
        }
        // Stop / halt program execution (S7 "PLC Stop", DNP3 "Stop Application").
        if (n.contains("plc stop") || n.contains("stop plc") || n.contains("stop cpu")
                || n.contains("stop application") || n.contains("cpu stop")
                || n.equals("stop")) {
            return PROCESS_STOP;
        }
        // Re-initialise device data/application/configuration.
        if (n.contains("reinitialize") || n.contains("re-initialize")
                || n.contains("reinitialise") || n.contains("initialize data")
                || n.contains("initialize application") || n.contains("initialise data")) {
            return REINIT;
        }
        // Disable spontaneous/unsolicited reporting (blinds the master).
        if (n.contains("disable unsolicited") || n.contains("disable spontaneous")) {
            return BLOCK_REPORTING;
        }
        // BACnet DeviceCommunicationControl.
        if (n.contains("device communication control") || n.contains("communication control")) {
            return COMM_CONTROL;
        }

        // Function-code fallbacks for protocols whose names may vary.
        if ("DNP3".equals(p) && functionCode != null) {
            switch (functionCode.toUpperCase(Locale.ROOT)) {
                case "0X0D": return DEVICE_RESTART;   // Cold Restart
                case "0X0E": return DEVICE_RESTART;   // Warm Restart
                case "0X12": return PROCESS_STOP;     // Stop Application
                case "0X0F": return REINIT;           // Initialize Data
                case "0X10": return REINIT;           // Initialize Application
                case "0X15": return BLOCK_REPORTING;  // Disable Unsolicited
                default: break;
            }
        }
        return null;
    }

    /**
     * True when the event looks like a protocol <i>response</i> rather than an
     * operator-issued command. A destructive command is always a request, so we
     * skip (a) error responses ({@code is_exception}) and (b) PDUs flowing
     * <i>out of</i> an ICS server port to an ephemeral client port - i.e. the
     * PLC/outstation replying. This stops an S7/BACnet response that echoes the
     * same function name from double-raising the anomaly. DNP3 responses already
     * carry fc 0x81/0x82 ("Response") which {@link #classify} never matches.
     */
    private static boolean isResponse(DpiEvent ev) {
        if (Boolean.TRUE.equals(ev.getIsException())) return true;
        Integer sp = ev.getSourcePort();
        Integer dp = ev.getDestinationPort();
        return sp != null && dp != null && isServerPort(sp) && !isServerPort(dp);
    }

    /** Well-known ICS server/listener ports for the protocols we dissect. */
    private static boolean isServerPort(int port) {
        switch (port) {
            case 102:    // S7comm / MMS (IEC 61850)
            case 502:    // Modbus
            case 2404:   // IEC 60870-5-104
            case 4840:   // OPC UA
            case 20000:  // DNP3
            case 44818:  // EtherNet/IP (CIP)
            case 47808:  // BACnet/IP
                return true;
            default:
                return false;
        }
    }

    private static String safe(String s) {
        return s == null ? "?" : s;
    }
}
