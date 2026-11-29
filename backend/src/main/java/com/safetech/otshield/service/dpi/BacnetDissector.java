package com.safetech.otshield.service.dpi;

import com.safetech.otshield.model.PacketInfo;

/**
 * Deep-packet-inspection dissector for BACnet/IP over UDP (IANA port 47808 /
 * 0xBAC0). BACnet is the dominant building-automation protocol (HVAC, lighting,
 * access), increasingly in scope for OT security, so decoding the APDU service
 * (ReadProperty / WriteProperty / Who-Is / I-Am, errors) gives real visibility
 * into reads vs writes vs discovery.
 *
 * <p>Frame layout:
 * <pre>
 *   BVLC: Type(1)=0x81 · Function(1) · Length(2, big-endian)
 *   NPDU: Version(1)=0x01 · Control(1) · [DNET/DLEN/DADR] · [SNET/SLEN/SADR]
 *         · [HopCount] (presence driven by Control bits)
 *   APDU: PDU-Type(high nibble of byte 0) · … · Service Choice
 * </pre>
 *
 * <p>The NPDU is variable length (optional addressing governed by the control
 * byte), so the APDU offset is computed from those flags. Only honest,
 * byte-derived fields are set; returns {@code null} on anything that is not
 * BACnet/IP or that carries a network-layer (non-APDU) message.
 */
public final class BacnetDissector {

    public static final int BACNET_IP_PORT = 47808;

    private BacnetDissector() {
        // Utility class
    }

    public static String dissect(byte[] p, int srcPort, int dstPort, PacketInfo info) {
        if (p == null || info == null || p.length < 6) {
            return null;
        }
        // --- BVLC ---
        if ((p[0] & 0xFF) != 0x81) {
            return null;   // not BACnet/IP
        }
        int bvlcFunc = p[1] & 0xFF;
        info.putDpiField("bvlc_function", bvlcFunctionName(bvlcFunc));

        // NPDU offset depends on the BVLC function. Handle the common NPDU-
        // carrying functions; others (results, registrations) have no APDU.
        int npduOff;
        switch (bvlcFunc) {
            case 0x0A:   // Original-Unicast-NPDU
            case 0x0B:   // Original-Broadcast-NPDU
                npduOff = 4;
                break;
            case 0x04:   // Forwarded-NPDU (6-byte B/IP address precedes NPDU)
                npduOff = 10;
                break;
            default:
                // BVLC-Result, Register-Foreign-Device, etc. - no APDU to parse,
                // but still a real BACnet event worth recording.
                info.putDpiField("function_name", bvlcFunctionName(bvlcFunc));
                info.putDpiField("pdu_kind", "other");
                info.putDpiField("is_write", "false");
                info.putDpiField("is_exception", String.valueOf(bvlcFunc == 0x00));
                return "BACnet: " + bvlcFunctionName(bvlcFunc);
        }
        if (npduOff + 2 > p.length) return null;

        // --- NPDU ---
        int version = p[npduOff] & 0xFF;
        if (version != 0x01) return null;   // BACnet NPDU version is always 1
        int control = p[npduOff + 1] & 0xFF;
        boolean networkMsg = (control & 0x80) != 0;   // bit7: network-layer msg (no APDU)
        boolean destPresent = (control & 0x20) != 0;  // bit5
        boolean srcPresent = (control & 0x08) != 0;   // bit3

        int off = npduOff + 2;
        if (destPresent) {
            if (off + 3 > p.length) return null;
            // DNET(2) + DLEN(1) + DADR(DLEN)
            int dlen = p[off + 2] & 0xFF;
            off += 3 + dlen;
        }
        if (srcPresent) {
            if (off + 3 > p.length) return null;
            int slen = p[off + 2] & 0xFF;
            off += 3 + slen;
        }
        if (destPresent) {
            off += 1; // Hop Count
        }

        if (networkMsg) {
            // Network-layer message (e.g. Who-Is-Router) - no application PDU.
            info.putDpiField("function_name", "Network Layer Message");
            info.putDpiField("pdu_kind", "other");
            info.putDpiField("is_write", "false");
            info.putDpiField("is_exception", "false");
            return "BACnet: Network Layer Message";
        }

        // --- APDU ---
        if (off >= p.length) return null;
        int apduType = (p[off] & 0xF0) >> 4;
        boolean isException = apduType == 5 || apduType == 6 || apduType == 7; // Error / Reject / Abort

        Integer serviceChoice = null;
        boolean confirmed = false;
        switch (apduType) {
            case 0: // Confirmed-Request: [0]type/flags [1]maxseg/resp [2]invokeID [3]service
                confirmed = true;
                if (off + 4 <= p.length) serviceChoice = p[off + 3] & 0xFF;
                break;
            case 1: // Unconfirmed-Request: [0]type [1]service
                if (off + 2 <= p.length) serviceChoice = p[off + 1] & 0xFF;
                break;
            case 2: // SimpleACK: [0]type [1]invokeID [2]service
            case 3: // ComplexACK: [0]type [1]invokeID [2]service (non-segmented)
                if (off + 3 <= p.length) serviceChoice = p[off + 2] & 0xFF;
                break;
            case 5: // Error: [0]type [1]invokeID [2]error-service-choice
                if (off + 3 <= p.length) serviceChoice = p[off + 2] & 0xFF;
                break;
            default:
                break; // SegmentACK / Reject / Abort - no service choice
        }

        String apduName = apduTypeName(apduType);
        String svcName = serviceChoice != null
                ? (confirmed || apduType >= 2 ? confirmedServiceName(serviceChoice)
                                               : unconfirmedServiceName(serviceChoice))
                : null;

        info.putDpiField("apdu_type", apduName);
        info.putDpiField("direction", apduType == 0 || apduType == 1 ? "request" : "response");
        if (serviceChoice != null) {
            info.putDpiField("function_code", String.valueOf(serviceChoice));
            info.putDpiField("function_name", svcName);
        } else {
            info.putDpiField("function_name", apduName);
        }

        boolean write = confirmed && serviceChoice != null
                && (serviceChoice == 15 || serviceChoice == 16); // WriteProperty / WritePropertyMultiple
        info.putDpiField("is_write", String.valueOf(write));
        info.putDpiField("pdu_kind", pduKind(apduType, confirmed, serviceChoice));
        info.putDpiField("is_exception", String.valueOf(isException));

        StringBuilder summary = new StringBuilder("BACnet: ").append(apduName);
        if (svcName != null) summary.append(" · ").append(svcName);
        if (isException) summary.append(" (error)");
        return summary.toString();
    }

    // --- Helpers -------------------------------------------------------------

    private static String pduKind(int apduType, boolean confirmed, Integer svc) {
        if (apduType == 5 || apduType == 6 || apduType == 7) return "other"; // error/reject/abort
        if (svc == null) return "other";
        if (confirmed) {
            if (svc == 15 || svc == 16) return "write";       // WriteProperty(Multiple)
            if (svc == 12 || svc == 14 || svc == 26) return "read"; // ReadProperty(Multiple)/ReadRange
        }
        return "other";
    }

    private static String bvlcFunctionName(int f) {
        switch (f) {
            case 0x00: return "BVLC-Result";
            case 0x01: return "Write-Broadcast-Distribution-Table";
            case 0x02: return "Read-Broadcast-Distribution-Table";
            case 0x04: return "Forwarded-NPDU";
            case 0x05: return "Register-Foreign-Device";
            case 0x0A: return "Original-Unicast-NPDU";
            case 0x0B: return "Original-Broadcast-NPDU";
            default:   return String.format("BVLC 0x%02X", f);
        }
    }

    private static String apduTypeName(int t) {
        switch (t) {
            case 0: return "Confirmed Request";
            case 1: return "Unconfirmed Request";
            case 2: return "Simple ACK";
            case 3: return "Complex ACK";
            case 4: return "Segment ACK";
            case 5: return "Error";
            case 6: return "Reject";
            case 7: return "Abort";
            default: return "APDU Type " + t;
        }
    }

    public static String confirmedServiceName(int svc) {
        switch (svc) {
            case 0:  return "Acknowledge Alarm";
            case 1:  return "Confirmed COV Notification";
            case 2:  return "Confirmed Event Notification";
            case 3:  return "Get Alarm Summary";
            case 4:  return "Get Enrollment Summary";
            case 5:  return "Subscribe COV";
            case 6:  return "Atomic Read File";
            case 7:  return "Atomic Write File";
            case 8:  return "Add List Element";
            case 9:  return "Remove List Element";
            case 10: return "Create Object";
            case 11: return "Delete Object";
            case 12: return "Read Property";
            case 14: return "Read Property Multiple";
            case 15: return "Write Property";
            case 16: return "Write Property Multiple";
            case 17: return "Device Communication Control";
            case 18: return "Confirmed Private Transfer";
            case 20: return "Reinitialize Device";
            case 26: return "Read Range";
            default: return String.format("Confirmed Service %d", svc);
        }
    }

    public static String unconfirmedServiceName(int svc) {
        switch (svc) {
            case 0:  return "I-Am";
            case 1:  return "I-Have";
            case 2:  return "Unconfirmed COV Notification";
            case 3:  return "Unconfirmed Event Notification";
            case 4:  return "Unconfirmed Private Transfer";
            case 5:  return "Unconfirmed Text Message";
            case 6:  return "Time Synchronization";
            case 7:  return "Who-Has";
            case 8:  return "Who-Is";
            case 9:  return "UTC Time Synchronization";
            default: return String.format("Unconfirmed Service %d", svc);
        }
    }
}
