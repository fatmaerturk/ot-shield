package com.safetech.otshield.service.dpi;

import com.safetech.otshield.model.PacketInfo;

/**
 * Deep-packet-inspection dissector for DNP3 (IEEE 1815) over TCP (IANA port
 * 20000). DNP3 is one of the most widely deployed SCADA protocols in electric,
 * water and oil/gas utilities, so surfacing its application-layer function
 * codes (READ / WRITE / OPERATE / restarts) is high-value for OT monitoring.
 *
 * <p>DNP3 TCP frame layout (little-endian addresses):
 * <pre>
 *   Data Link Layer (10 bytes incl. CRC)
 *   ┌────────┬───────┬────────┬─────────┬──────────┬───────┐
 *   │ 0x0564 │ Len(1)│ Ctrl(1)│ Dest(2) │ Src(2)   │ CRC(2)│
 *   └────────┴───────┴────────┴─────────┴──────────┴───────┘
 *   User data (first 16-byte block carries the headers we read):
 *   ┌────────────┬──────────────┬──────────┬─────────────────┐
 *   │ Transport(1)│ App Ctrl(1)  │ App FC(1)│ (IIN(2) on resp)│
 *   └────────────┴──────────────┴──────────┴─────────────────┘
 * </pre>
 *
 * <p>The transport byte, application control byte and application function
 * code all fall inside the first user-data block (offsets 10..14), i.e. before
 * the first block CRC at offset 26, so these offsets are safe to read without
 * de-stuffing the per-block CRCs.
 *
 * <p>Only honest, byte-derived fields are populated. When the buffer is too
 * short or the start octets / length are not DNP3, the dissector returns
 * {@code null} and sets nothing - better no DPI event than a fabricated one.
 */
public final class Dnp3Dissector {

    public static final int DNP3_TCP_PORT = 20000;

    /** Data-link header length including the link-layer CRC. */
    private static final int DL_HEADER_LEN = 10;

    private Dnp3Dissector() {
        // Utility class
    }

    /**
     * Parse a DNP3 TCP payload. Safe on any byte array - returns {@code null}
     * when the buffer is not a recognisable DNP3 frame.
     *
     * @param payload raw TCP payload (starting at the 0x05 0x64 start octets)
     * @param srcPort TCP source port
     * @param dstPort TCP destination port
     * @param info    packet info to enrich; must not be null
     * @return compact one-line summary, or {@code null} when nothing parsed
     */
    public static String dissect(byte[] payload, int srcPort, int dstPort, PacketInfo info) {
        if (payload == null || info == null || payload.length < DL_HEADER_LEN) {
            return null;
        }
        // Start octets 0x05 0x64 identify a DNP3 data-link frame.
        if ((payload[0] & 0xFF) != 0x05 || (payload[1] & 0xFF) != 0x64) {
            return null;
        }

        int dlLen = payload[2] & 0xFF;      // counts Ctrl+Dest+Src+user data (excl. CRCs); min 5
        if (dlLen < 5) {
            return null;
        }
        int ctrl = payload[3] & 0xFF;
        boolean prm = (ctrl & 0x40) != 0;   // PRM: 1 = primary (master->outstation request)
        int dlFunc = ctrl & 0x0F;
        int dest = u16le(payload, 4);
        int src = u16le(payload, 6);

        info.putDpiField("dl_source", String.valueOf(src));
        info.putDpiField("dl_destination", String.valueOf(dest));
        info.putDpiField("dl_control", String.format("0x%02X", ctrl));
        info.putDpiField("dl_function", dlFunctionName(prm, dlFunc));

        StringBuilder summary = new StringBuilder("DNP3");

        // Link-layer-only frame (no application data, e.g. link reset / ACK /
        // link-status). dlLen == 5 means only control+addresses, no user data.
        // Emit no application fields so buildDpiEvent can skip pure handshakes.
        boolean hasAppLayer = dlLen > 5 && payload.length >= DL_HEADER_LEN + 3;
        if (!hasAppLayer) {
            summary.append(" Link: ").append(dlFunctionName(prm, dlFunc))
                   .append(" · ").append(src).append("→").append(dest);
            return summary.toString();
        }

        // Application layer (offsets are CRC-safe within the first data block).
        int appCtrl = payload[DL_HEADER_LEN + 1] & 0xFF;      // offset 11
        int appFc = payload[DL_HEADER_LEN + 2] & 0xFF;        // offset 12
        boolean isResponse = appFc >= 0x81;                   // 129/130 are responses
        // Prefer the DNP3 app semantics; cross-check with port direction.
        boolean isRequest = !isResponse
                && (dstPort == DNP3_TCP_PORT || srcPort != DNP3_TCP_PORT);

        info.putDpiField("app_control", String.format("0x%02X", appCtrl));
        info.putDpiField("function_code", String.format("0x%02X", appFc));
        info.putDpiField("function_name", functionName(appFc));
        info.putDpiField("direction", isResponse ? "response" : (isRequest ? "request" : "response"));

        boolean write = isControlFunction(appFc);
        info.putDpiField("is_write", String.valueOf(write));
        info.putDpiField("pdu_kind", pduKind(appFc));

        summary.append(": ").append(functionName(appFc));

        // Internal Indications on a response carry outstation error flags.
        boolean isException = false;
        if (isResponse && payload.length >= DL_HEADER_LEN + 5) {
            int iin1 = payload[DL_HEADER_LEN + 3] & 0xFF;     // offset 13
            int iin2 = payload[DL_HEADER_LEN + 4] & 0xFF;     // offset 14
            info.putDpiField("iin", String.format("0x%02X%02X", iin1, iin2));
            // IIN2 low bits: 0=FUNC_NOT_SUPPORTED, 1=OBJECT_UNKNOWN,
            // 2=PARAMETER_ERROR. Any of these means the request was rejected.
            if ((iin2 & 0x07) != 0) {
                isException = true;
                info.putDpiField("iin_error", iinErrorName(iin2));
                summary.append(" · ERROR ").append(iinErrorName(iin2));
            }
            // IIN1 bit7 = DEVICE_RESTART is operationally notable, surface it.
            if ((iin1 & 0x80) != 0) {
                info.putDpiField("device_restart", "true");
            }
        }
        info.putDpiField("is_exception", String.valueOf(isException));

        // Decode the first object header (group / variation / qualifier) so the
        // UI shows WHICH data points or control blocks the request touched -
        // e.g. g12v1 (Binary Output Command / CROB) on an OPERATE is a control
        // write, g60v1 (Class 0 data) on a READ is a poll. Object bytes sit in
        // the first user-data block, so stay within offset 25 to avoid the
        // per-block CRC.
        int objOff = DL_HEADER_LEN + (isResponse ? 5 : 3);
        if (objOff + 3 <= payload.length && objOff + 3 <= DL_HEADER_LEN + 16) {
            int group = payload[objOff] & 0xFF;
            int variation = payload[objOff + 1] & 0xFF;
            int qualifier = payload[objOff + 2] & 0xFF;
            info.putDpiField("dnp3_group", String.valueOf(group));
            info.putDpiField("dnp3_variation", String.valueOf(variation));
            info.putDpiField("dnp3_qualifier", String.format("0x%02X", qualifier));
            String objName = objectName(group);
            info.putDpiField("dnp3_object", String.format("g%dv%d (%s)", group, variation, objName));
            summary.append(" · g").append(group).append('v').append(variation)
                   .append(' ').append(objName);
        }

        summary.append(" · ").append(src).append("→").append(dest);
        return summary.toString();
    }

    private static String objectName(int group) {
        switch (group) {
            case 1:   return "Binary Input";
            case 2:   return "Binary Input Event";
            case 3:   return "Double-bit Binary Input";
            case 10:  return "Binary Output Status";
            case 12:  return "Binary Output Command (CROB)";
            case 20:  return "Counter";
            case 21:  return "Frozen Counter";
            case 22:  return "Counter Event";
            case 30:  return "Analog Input";
            case 32:  return "Analog Input Event";
            case 40:  return "Analog Output Status";
            case 41:  return "Analog Output Command";
            case 50:  return "Time and Date";
            case 60:  return "Class Data";
            case 70:  return "File Control";
            case 80:  return "Internal Indications";
            case 110: return "Octet String";
            default:  return "Group " + group;
        }
    }

    // --- Helpers -----------------------------------------------------------

    private static int u16le(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    /** Control/output application functions that change outstation state. */
    private static boolean isControlFunction(int fc) {
        switch (fc) {
            case 0x02: // WRITE
            case 0x03: // SELECT
            case 0x04: // OPERATE
            case 0x05: // DIRECT_OPERATE
            case 0x06: // DIRECT_OPERATE_NR
                return true;
            default:
                return false;
        }
    }

    private static String pduKind(int fc) {
        if (fc == 0x01) return "read";                 // READ
        if (isControlFunction(fc)) return "write";
        switch (fc) {
            case 0x0D: // COLD_RESTART
            case 0x0E: // WARM_RESTART
            case 0x0F: // INITIALIZE_DATA
            case 0x10: // INITIALIZE_APPL
            case 0x11: // START_APPL
            case 0x12: // STOP_APPL
            case 0x13: // SAVE_CONFIG
            case 0x14: // ENABLE_UNSOLICITED
            case 0x15: // DISABLE_UNSOLICITED
                return "write";                        // state-changing control
            default:
                return "other";
        }
    }

    public static String functionName(int fc) {
        switch (fc) {
            case 0x00: return "Confirm";
            case 0x01: return "Read";
            case 0x02: return "Write";
            case 0x03: return "Select";
            case 0x04: return "Operate";
            case 0x05: return "Direct Operate";
            case 0x06: return "Direct Operate (No Ack)";
            case 0x07: return "Immediate Freeze";
            case 0x08: return "Immediate Freeze (No Ack)";
            case 0x09: return "Freeze Clear";
            case 0x0A: return "Freeze Clear (No Ack)";
            case 0x0B: return "Freeze At Time";
            case 0x0D: return "Cold Restart";
            case 0x0E: return "Warm Restart";
            case 0x0F: return "Initialize Data";
            case 0x10: return "Initialize Application";
            case 0x11: return "Start Application";
            case 0x12: return "Stop Application";
            case 0x13: return "Save Configuration";
            case 0x14: return "Enable Unsolicited";
            case 0x15: return "Disable Unsolicited";
            case 0x16: return "Assign Class";
            case 0x17: return "Delay Measurement";
            case 0x18: return "Record Current Time";
            case 0x19: return "Open File";
            case 0x1A: return "Close File";
            case 0x81: return "Response";
            case 0x82: return "Unsolicited Response";
            default:   return String.format("Function 0x%02X", fc);
        }
    }

    private static String dlFunctionName(boolean prm, int fc) {
        if (prm) {
            switch (fc) {
                case 0x00: return "Reset Link States";
                case 0x02: return "Test Link States";
                case 0x03: return "Confirmed User Data";
                case 0x04: return "Unconfirmed User Data";
                case 0x09: return "Request Link Status";
                default:   return String.format("Primary FC %d", fc);
            }
        }
        switch (fc) {
            case 0x00: return "ACK";
            case 0x01: return "NACK";
            case 0x0B: return "Link Status";
            case 0x0F: return "Not Supported";
            default:   return String.format("Secondary FC %d", fc);
        }
    }

    private static String iinErrorName(int iin2) {
        if ((iin2 & 0x01) != 0) return "Function Not Supported";
        if ((iin2 & 0x02) != 0) return "Object Unknown";
        if ((iin2 & 0x04) != 0) return "Parameter Error";
        return "Error";
    }
}
