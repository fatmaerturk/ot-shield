package com.safetech.otshield.service.dpi;

import com.safetech.otshield.model.PacketInfo;

/**
 * Deep-packet-inspection dissector for IEC 61850 MMS (Manufacturing Message
 * Specification, ISO 9506) carried over ISO-on-TCP (TPKT + COTP) on TCP port
 * 102 - the same transport S7comm uses. MMS is the client/server half of IEC
 * 61850 substation automation (SCADA reading/writing IED data objects), so
 * decoding the confirmed service (Read / Write / GetNameList / …) and the PDU
 * type gives real visibility into energy-sector OT traffic.
 *
 * <p>Because S7comm and MMS share port 102, this dissector is used as a
 * fallback after the S7 dissector declines: it validates the TPKT/COTP data
 * frame, then walks the BER-encoded OSI upper layers to the MMS PDU. The MMS
 * confirmed PDU is disambiguated from the identically-tagged presentation
 * wrapper by requiring its first child to be the INTEGER {@code invokeID}.
 *
 * <p>Bounds-checked; returns {@code null} on anything that is not a locatable
 * MMS PDU - no fabricated fields.
 */
public final class MmsDissector {

    private MmsDissector() {
        // Utility class
    }

    public static String dissect(byte[] payload, int srcPort, int dstPort, PacketInfo info) {
        if (payload == null || info == null || payload.length < 7) {
            return null;
        }
        // --- TPKT (RFC 1006) ---
        if ((payload[0] & 0xFF) != 0x03 || (payload[1] & 0xFF) != 0x00) {
            return null;
        }
        // --- COTP ---
        int li = payload[4] & 0xFF;              // length indicator
        int cotpType = payload[5] & 0xFF;        // 0xF0 = DT (data)
        if (cotpType != 0xF0) {
            return null;                          // only data PDUs carry MMS
        }
        int start = 4 + 1 + li;                  // first byte after the COTP header
        if (start >= payload.length) return null;
        // S7comm would start its payload with 0x32 here; let the S7 dissector own it.
        if ((payload[start] & 0xFF) == 0x32) {
            return null;
        }

        // --- Locate the MMS PDU by walking the BER upper layers ---
        int[] found = new int[]{-1};
        locateMmsPdu(payload, start, payload.length, 0, found);
        int pduOff = found[0];
        if (pduOff < 0) return null;

        int pduTag = payload[pduOff] & 0xFF;
        int[] ls = new int[1];
        int contentOff = readLen(payload, pduOff + 1, ls);
        if (contentOff < 0) return null;
        int contentEnd = Math.min(payload.length, contentOff + ls[0]);

        String pduName = pduTypeName(pduTag);
        info.putDpiField("mms_pdu_type", pduName);
        boolean isException = pduTag == 0xA2 || pduTag == 0xAA; // confirmed-error / initiate-error
        boolean isRequest = pduTag == 0xA0 || pduTag == 0xA3 || pduTag == 0xA8;
        info.putDpiField("direction", isRequest ? "request" : "response");

        Integer serviceTag = null;
        // confirmed-Request/Response: [ invokeID(0x02), confirmedService(0xAn) ]
        if (pduTag == 0xA0 || pduTag == 0xA1) {
            int c = contentOff;
            // first child: invokeID (INTEGER) - skip it
            int[] l1 = new int[1];
            int v1 = readLen(payload, c + 1, l1);
            if (v1 >= 0) {
                int c2 = v1 + l1[0];             // second child = the service CHOICE
                if (c2 < contentEnd) {
                    serviceTag = payload[c2] & 0xFF;
                }
            }
        }

        if (serviceTag != null) {
            int svc = serviceTag & 0x1F;         // context tag number = service id
            info.putDpiField("function_code", String.valueOf(svc));
            info.putDpiField("function_name", serviceName(svc));
            boolean write = svc == 5;            // write
            info.putDpiField("is_write", String.valueOf(write));
            info.putDpiField("pdu_kind", svc == 4 ? "read" : svc == 5 ? "write" : "other");
        } else {
            info.putDpiField("function_name", pduName);
            info.putDpiField("is_write", "false");
            info.putDpiField("pdu_kind", "other");
        }
        info.putDpiField("is_exception", String.valueOf(isException));

        StringBuilder summary = new StringBuilder("MMS: ").append(pduName);
        if (serviceTag != null) summary.append(" · ").append(serviceName(serviceTag & 0x1F));
        if (isException) summary.append(" (error)");
        return summary.toString();
    }

    /**
     * Recursively search BER TLVs in {@code [off, end)} for an MMS PDU. A
     * confirmed PDU (0xA0/0xA1/0xA2) is only accepted when its first child is an
     * INTEGER invokeID (tag 0x02) - this distinguishes the MMS confirmed-Request
     * PDU from the identically-tagged ISO 8823 presentation "single-ASN1-type"
     * wrapper, whose first child is itself a context tag. Initiate / unconfirmed
     * PDUs are accepted directly. Writes the PDU offset into {@code out[0]}.
     */
    private static void locateMmsPdu(byte[] b, int off, int end, int depth, int[] out) {
        if (depth > 8 || out[0] >= 0) return;
        int p = off;
        int guard = 0;
        while (p < end && guard++ < 64 && out[0] < 0) {
            int tag = b[p] & 0xFF;
            int[] ls = new int[1];
            int vOff = readLen(b, p + 1, ls);
            if (vOff < 0 || vOff + ls[0] > b.length) return;
            int vEnd = vOff + ls[0];

            boolean accepted = false;
            if (tag == 0xA0 || tag == 0xA1 || tag == 0xA2) {
                // confirmed PDU iff first child is INTEGER invokeID
                if (vOff < vEnd && (b[vOff] & 0xFF) == 0x02) {
                    out[0] = p;
                    accepted = true;
                }
            } else if (tag == 0xA3 || tag == 0xA8 || tag == 0xA9 || tag == 0xAA) {
                out[0] = p;                       // unconfirmed / initiate PDUs
                accepted = true;
            }
            if (!accepted && (tag & 0x20) != 0) { // constructed -> descend
                locateMmsPdu(b, vOff, vEnd, depth + 1, out);
            }
            p = vEnd;
        }
    }

    // --- Helpers -------------------------------------------------------------

    private static String pduTypeName(int tag) {
        switch (tag) {
            case 0xA0: return "Confirmed Request";
            case 0xA1: return "Confirmed Response";
            case 0xA2: return "Confirmed Error";
            case 0xA3: return "Unconfirmed";
            case 0xA8: return "Initiate Request";
            case 0xA9: return "Initiate Response";
            case 0xAA: return "Initiate Error";
            case 0xAB: return "Conclude Request";
            case 0xAC: return "Conclude Response";
            default:   return String.format("PDU 0x%02X", tag);
        }
    }

    public static String serviceName(int svc) {
        switch (svc) {
            case 0:  return "Status";
            case 1:  return "Get Name List";
            case 2:  return "Identify";
            case 3:  return "Rename";
            case 4:  return "Read";
            case 5:  return "Write";
            case 6:  return "Get Variable Access Attributes";
            case 7:  return "Define Named Variable";
            case 11: return "Delete Variable Access";
            case 12: return "Define Named Variable List";
            case 13: return "Get Named Variable List Attributes";
            case 14: return "Delete Named Variable List";
            case 19: return "Get Capability List";
            case 20: return "File Open";
            case 21: return "File Read";
            case 22: return "File Close";
            default: return String.format("Service %d", svc);
        }
    }

    private static int readLen(byte[] b, int off, int[] out) {
        if (off >= b.length) return -1;
        int first = b[off] & 0xFF;
        if ((first & 0x80) == 0) {
            out[0] = first;
            return off + 1;
        }
        int n = first & 0x7F;
        if (n == 0 || n > 4 || off + 1 + n > b.length) return -1;
        int len = 0;
        for (int i = 0; i < n; i++) {
            len = (len << 8) | (b[off + 1 + i] & 0xFF);
        }
        if (len < 0) return -1;
        out[0] = len;
        return off + 1 + n;
    }
}
