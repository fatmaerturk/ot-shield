package com.safetech.otshield.service.dpi;

import com.safetech.otshield.model.PacketInfo;

/**
 * Deep-packet-inspection dissector for EtherNet/IP (ODVA) and the embedded CIP
 * message over TCP (IANA port 44818). EtherNet/IP is the dominant protocol on
 * Rockwell / Allen-Bradley plants, so decoding the encapsulation command and -
 * when present - the CIP service (Get/Set Attribute, Read/Write Tag, Forward
 * Open, resets) gives real visibility into reads vs writes vs control.
 *
 * <p>Encapsulation header (24 bytes, little-endian):
 * <pre>
 *   ┌──────────┬────────┬─────────────┬────────┬────────────┬─────────┐
 *   │ Cmd(2)   │ Len(2) │ Session(4)  │ Stat(4)│ Context(8) │ Opt(4)  │
 *   └──────────┴────────┴─────────────┴────────┴────────────┴─────────┘
 * </pre>
 * For {@code SendRRData} (0x6F) / {@code SendUnitData} (0x70) the data portion
 * holds an interface handle (4) + timeout (2) then a Common Packet Format list
 * whose data item (type 0x00B2 unconnected, or 0x00B1 connected) carries the
 * CIP request/response.
 *
 * <p>CIP message: {@code service(1)} (high bit set on a response) then either a
 * request path or, on a response, {@code reserved(1) + general_status(1)}. A
 * non-zero general status marks the operation as failed (exception).
 *
 * <p>Parsing is fully bounds-checked and returns {@code null} on anything that
 * is not recognisable EtherNet/IP - no fabricated fields.
 */
public final class EtherNetIpDissector {

    public static final int ENIP_TCP_PORT = 44818;
    private static final int ENCAP_HEADER_LEN = 24;

    private EtherNetIpDissector() {
        // Utility class
    }

    /**
     * Parse an EtherNet/IP TCP payload. Safe on any byte array.
     *
     * @param payload raw TCP payload (starting at the encapsulation header)
     * @param srcPort TCP source port
     * @param dstPort TCP destination port
     * @param info    packet info to enrich; must not be null
     * @return compact one-line summary, or {@code null} when nothing parsed
     */
    public static String dissect(byte[] payload, int srcPort, int dstPort, PacketInfo info) {
        if (payload == null || info == null || payload.length < ENCAP_HEADER_LEN) {
            return null;
        }

        int cmd = u16le(payload, 0);
        int dataLen = u16le(payload, 2);
        int status = u32le(payload, 8);

        // Command must be a known EtherNet/IP encapsulation command, otherwise
        // this is almost certainly not ENIP happening to use port 44818.
        String cmdName = commandName(cmd);
        if (cmdName == null) {
            return null;
        }
        // Declared data length must fit the buffer (allow trailing bytes).
        if (dataLen < 0 || dataLen > payload.length - ENCAP_HEADER_LEN) {
            return null;
        }

        info.putDpiField("enip_command", String.format("0x%04X", cmd));
        info.putDpiField("enip_command_name", cmdName);
        info.putDpiField("enip_status", String.format("0x%08X", status));
        boolean toDevice = dstPort == ENIP_TCP_PORT && srcPort != ENIP_TCP_PORT;
        info.putDpiField("direction", toDevice ? "request" : "response");

        StringBuilder summary = new StringBuilder("EtherNet/IP: ").append(cmdName);

        // Only SendRRData / SendUnitData carry an embedded CIP message.
        boolean cipParsed = false;
        if ((cmd == 0x6F || cmd == 0x70)) {
            Integer cipOff = findCipOffset(payload);
            if (cipOff != null && cipOff < payload.length) {
                cipParsed = parseCip(payload, cipOff, info, summary);
            }
        }

        if (!cipParsed) {
            // No CIP body (session mgmt, list services, etc.) - still a real
            // event: expose the encapsulation command as the function so the
            // protocol tree / rule engine have something meaningful.
            info.putDpiField("function_code", String.format("0x%04X", cmd));
            info.putDpiField("function_name", cmdName);
            info.putDpiField("pdu_kind", "other");
            info.putDpiField("is_write", "false");
            info.putDpiField("is_exception", String.valueOf(status != 0));
        }

        return summary.toString();
    }

    // --- CIP -----------------------------------------------------------------

    /**
     * Locate the CIP message inside a SendRRData / SendUnitData payload by
     * walking the Common Packet Format item list to the data item (0x00B1 /
     * 0x00B2). Returns the absolute offset of the first CIP byte, or null.
     */
    private static Integer findCipOffset(byte[] p) {
        // data portion starts after the 24-byte header; then interface handle
        // (4) + timeout (2) precede the CPF list.
        int off = ENCAP_HEADER_LEN + 6;
        if (off + 2 > p.length) return null;
        int itemCount = u16le(p, off);
        off += 2;
        if (itemCount < 1 || itemCount > 8) return null;   // sane CPF item count

        for (int i = 0; i < itemCount; i++) {
            if (off + 4 > p.length) return null;
            int typeId = u16le(p, off);
            int len = u16le(p, off + 2);
            int itemData = off + 4;
            if (itemData + len > p.length) return null;
            if (typeId == 0x00B2) {            // Unconnected Data Item -> CIP starts here
                return itemData;
            }
            if (typeId == 0x00B1) {            // Connected Data Item -> 2-byte seq count, then CIP
                return len >= 2 ? itemData + 2 : null;
            }
            off = itemData + len;
        }
        return null;
    }

    /** Parse the CIP service header. Returns true if canonical fields were set. */
    private static boolean parseCip(byte[] p, int off, PacketInfo info, StringBuilder summary) {
        if (off + 1 > p.length) return false;
        int serviceByte = p[off] & 0xFF;
        boolean isResponse = (serviceByte & 0x80) != 0;
        int service = serviceByte & 0x7F;

        info.putDpiField("cip_service", String.format("0x%02X", service));
        info.putDpiField("cip_service_name", cipServiceName(service));
        info.putDpiField("function_code", String.format("0x%02X", service));
        info.putDpiField("function_name", cipServiceName(service));
        info.putDpiField("direction", isResponse ? "response" : "request");

        boolean write = isWriteService(service);
        info.putDpiField("is_write", String.valueOf(write));
        info.putDpiField("pdu_kind", pduKind(service));

        boolean isException = false;
        if (isResponse) {
            // response: service(1) reserved(1) general_status(1) [...]
            if (off + 3 <= p.length) {
                int genStatus = p[off + 2] & 0xFF;
                info.putDpiField("cip_status", String.format("0x%02X", genStatus));
                if (genStatus != 0) {
                    isException = true;
                    info.putDpiField("cip_status_name", cipStatusName(genStatus));
                    summary.append(" · ").append(cipServiceName(service))
                           .append(" FAILED (").append(cipStatusName(genStatus)).append(")");
                } else {
                    summary.append(" · ").append(cipServiceName(service)).append(" OK");
                }
            }
        } else {
            summary.append(" · ").append(cipServiceName(service));
            // Request: decode the EPATH - the symbolic tag name (Logix) or the
            // class/instance/attribute the service targets.
            if (off + 2 <= p.length) {
                int pathSizeWords = p[off + 1] & 0xFF;
                int pathStart = off + 2;
                int pathEnd = Math.min(p.length, pathStart + pathSizeWords * 2);
                parseEpath(p, pathStart, pathEnd, info, summary);
            }
        }
        info.putDpiField("is_exception", String.valueOf(isException));
        return true;
    }

    /**
     * Decode a CIP EPATH (request path): the ANSI Extended Symbol segment gives
     * the Logix tag name; logical segments give class / instance / attribute.
     */
    private static void parseEpath(byte[] p, int start, int end, PacketInfo info, StringBuilder summary) {
        int i = start;
        int guard = 0;
        Integer cls = null, inst = null, attr = null;
        String tag = null;
        while (i < end && guard++ < 16) {
            int seg = p[i] & 0xFF;
            if (seg == 0x91) {                 // ANSI Extended Symbol Segment (tag name)
                if (i + 2 > end) break;
                int nameLen = p[i + 1] & 0xFF;
                int nameStart = i + 2;
                if (nameStart + nameLen > end) break;
                tag = new String(p, nameStart, Math.min(nameLen, 128), java.nio.charset.StandardCharsets.US_ASCII);
                int padded = nameLen + (nameLen & 1);   // names are word-aligned
                i = nameStart + padded;
            } else if (seg == 0x20) {          // 8-bit class
                if (i + 2 > end) break; cls = p[i + 1] & 0xFF; i += 2;
            } else if (seg == 0x21) {          // 16-bit class
                if (i + 4 > end) break; cls = (p[i + 2] & 0xFF) | ((p[i + 3] & 0xFF) << 8); i += 4;
            } else if (seg == 0x24) {          // 8-bit instance
                if (i + 2 > end) break; inst = p[i + 1] & 0xFF; i += 2;
            } else if (seg == 0x25) {          // 16-bit instance
                if (i + 4 > end) break; inst = (p[i + 2] & 0xFF) | ((p[i + 3] & 0xFF) << 8); i += 4;
            } else if (seg == 0x30) {          // 8-bit attribute
                if (i + 2 > end) break; attr = p[i + 1] & 0xFF; i += 2;
            } else if (seg == 0x31) {          // 16-bit attribute
                if (i + 4 > end) break; attr = (p[i + 2] & 0xFF) | ((p[i + 3] & 0xFF) << 8); i += 4;
            } else {
                break;                          // unknown segment - stop (no guessing)
            }
        }
        if (tag != null) {
            info.putDpiField("cip_tag", tag);
            summary.append(" · tag=").append(tag);
        }
        if (cls != null) {
            info.putDpiField("cip_class", String.format("0x%02X", cls));
            info.putDpiField("cip_class_name", cipClassName(cls));
            summary.append(" · class=").append(cipClassName(cls));
        }
        if (inst != null) info.putDpiField("cip_instance", String.valueOf(inst));
        if (attr != null) info.putDpiField("cip_attribute", String.valueOf(attr));
    }

    private static String cipClassName(int cls) {
        switch (cls) {
            case 0x01: return "Identity";
            case 0x02: return "Message Router";
            case 0x04: return "Assembly";
            case 0x06: return "Connection Manager";
            case 0x28: return "Motor Data";
            case 0x29: return "Control Supervisor";
            case 0x2A: return "AC/DC Drive";
            case 0x6B: return "Logix Symbol";
            case 0x72: return "Message";
            case 0xAC: return "Logix Program";
            default:   return String.format("Class 0x%02X", cls);
        }
    }

    private static boolean isWriteService(int svc) {
        switch (svc) {
            case 0x02: // Set_Attributes_All
            case 0x04: // Set_Attribute_List
            case 0x10: // Set_Attribute_Single
            case 0x4D: // Write Tag (Logix)
            case 0x53: // Write Tag Fragmented
                return true;
            default:
                return false;
        }
    }

    private static String pduKind(int svc) {
        switch (svc) {
            case 0x01: // Get_Attributes_All
            case 0x03: // Get_Attribute_List
            case 0x0E: // Get_Attribute_Single
            case 0x4C: // Read Tag
            case 0x52: // Read Tag Fragmented / Unconnected Send
            case 0x55: // Get Instance Attribute List
            case 0x18: // Get Member
                return "read";
            case 0x02: // Set_Attributes_All
            case 0x04: // Set_Attribute_List
            case 0x10: // Set_Attribute_Single
            case 0x4D: // Write Tag
            case 0x53: // Write Tag Fragmented
            case 0x05: // Reset
            case 0x06: // Start
            case 0x07: // Stop
            case 0x08: // Create
            case 0x09: // Delete
            case 0x15: // Restore
            case 0x19: // Set Member
            case 0x54: // Forward Open
            case 0x4E: // Forward Close
                return "write";
            default:
                return "other";
        }
    }

    public static String cipServiceName(int svc) {
        switch (svc) {
            case 0x01: return "Get Attributes All";
            case 0x02: return "Set Attributes All";
            case 0x03: return "Get Attribute List";
            case 0x04: return "Set Attribute List";
            case 0x05: return "Reset";
            case 0x06: return "Start";
            case 0x07: return "Stop";
            case 0x08: return "Create";
            case 0x09: return "Delete";
            case 0x0A: return "Multiple Service Packet";
            case 0x0D: return "Apply Attributes";
            case 0x0E: return "Get Attribute Single";
            case 0x10: return "Set Attribute Single";
            case 0x11: return "Find Next Object Instance";
            case 0x14: return "Error Response";
            case 0x15: return "Restore";
            case 0x16: return "Save";
            case 0x17: return "No Operation";
            case 0x18: return "Get Member";
            case 0x19: return "Set Member";
            case 0x4C: return "Read Tag";
            case 0x4D: return "Write Tag";
            case 0x4E: return "Forward Close";
            case 0x52: return "Read Tag Fragmented / Unconnected Send";
            case 0x53: return "Write Tag Fragmented";
            case 0x54: return "Forward Open";
            case 0x55: return "Get Instance Attribute List";
            default:   return String.format("CIP Service 0x%02X", svc);
        }
    }

    public static String commandName(int cmd) {
        switch (cmd) {
            case 0x0004: return "List Services";
            case 0x0063: return "List Identity";
            case 0x0064: return "List Interfaces";
            case 0x0065: return "Register Session";
            case 0x0066: return "Unregister Session";
            case 0x006F: return "Send RR Data";
            case 0x0070: return "Send Unit Data";
            case 0x0072: return "Indicate Status";
            case 0x0073: return "Cancel";
            default:     return null;   // unknown command -> not ENIP
        }
    }

    private static String cipStatusName(int status) {
        switch (status) {
            case 0x01: return "Connection Failure";
            case 0x02: return "Resource Unavailable";
            case 0x03: return "Invalid Parameter Value";
            case 0x04: return "Path Segment Error";
            case 0x05: return "Path Destination Unknown";
            case 0x08: return "Service Not Supported";
            case 0x09: return "Invalid Attribute Value";
            case 0x0C: return "Object State Conflict";
            case 0x0E: return "Attribute Not Settable";
            case 0x0F: return "Privilege Violation";
            case 0x13: return "Not Enough Data";
            case 0x14: return "Attribute Not Supported";
            case 0x1E: return "Embedded Service Error";
            default:   return String.format("Status 0x%02X", status);
        }
    }

    private static int u16le(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static int u32le(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }
}
