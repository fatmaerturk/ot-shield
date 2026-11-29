package com.safetech.otshield.service.dpi;

import com.safetech.otshield.model.PacketInfo;

import java.nio.charset.StandardCharsets;

/**
 * Deep-packet-inspection dissector for IEC 61850 GOOSE (Generic Object Oriented
 * Substation Event), carried directly over Ethernet (EtherType 0x88B8), not
 * IP. GOOSE multicasts protection/trip signals between substation IEDs with
 * millisecond timing, so its {@code stNum} / {@code sqNum} counters and the
 * {@code test} flag are prime targets for substation attacks (GOOSE poisoning,
 * stNum spoofing) - surfacing them is high-value for energy-sector monitoring.
 *
 * <p>GOOSE Ethernet payload layout (after the 0x88B8 EtherType):
 * <pre>
 *   APPID(2) · Length(2) · Reserved1(2) · Reserved2(2)   [8-byte header]
 *   goosePdu  [APPLICATION 1] 0x61 { BER context fields }
 *     [0] gocbRef  [1] timeAllowedToLive  [2] datSet  [3] goID  [4] t
 *     [5] stNum    [6] sqNum  [7] test  [8] confRev  [9] ndsCom
 *     [10] numDatSetEntries  [11] allData
 * </pre>
 *
 * <p>Bounds-checked; returns {@code null} when the buffer is not a GOOSE PDU.
 */
public final class GooseDissector {

    public static final int GOOSE_ETHERTYPE = 0x88B8;

    private GooseDissector() {
        // Utility class
    }

    /**
     * @param payload Ethernet payload starting at the GOOSE APPID field
     * @param info    packet info to enrich; must not be null
     * @return one-line summary, or {@code null} when not a GOOSE PDU
     */
    public static String dissect(byte[] payload, PacketInfo info) {
        if (payload == null || info == null || payload.length < 10) {
            return null;
        }
        int appid = u16be(payload, 0);
        // goosePdu APPLICATION 1 tag follows the 8-byte GOOSE header.
        int off = 8;
        if ((payload[off] & 0xFF) != 0x61) {
            return null;
        }
        int[] lenState = new int[1];
        int pduContentOff = readLen(payload, off + 1, lenState);
        if (pduContentOff < 0) return null;
        int pduEnd = Math.min(payload.length, pduContentOff + lenState[0]);

        info.putDpiField("appid", String.format("0x%04X", appid));
        info.putDpiField("function_code", "GOOSE");
        info.putDpiField("function_name", "GOOSE Publish");
        info.putDpiField("pdu_kind", "publish");
        info.putDpiField("is_write", "false");

        String goId = null;
        Long stNum = null, sqNum = null;
        Boolean test = null;

        // Walk the BER context fields inside the goosePdu.
        int p = pduContentOff;
        int guard = 0;
        while (p < pduEnd && guard++ < 32) {
            int tag = payload[p] & 0xFF;
            int[] ls = new int[1];
            int vOff = readLen(payload, p + 1, ls);
            if (vOff < 0 || vOff + ls[0] > payload.length) break;
            int vLen = ls[0];
            switch (tag) {
                case 0x80: // gocbRef
                    info.putDpiField("gocb_ref", str(payload, vOff, vLen));
                    break;
                case 0x82: // datSet
                    info.putDpiField("dataset", str(payload, vOff, vLen));
                    break;
                case 0x83: // goID
                    goId = str(payload, vOff, vLen);
                    info.putDpiField("go_id", goId);
                    break;
                case 0x85: // stNum
                    stNum = uint(payload, vOff, vLen);
                    info.putDpiField("st_num", String.valueOf(stNum));
                    break;
                case 0x86: // sqNum
                    sqNum = uint(payload, vOff, vLen);
                    info.putDpiField("sq_num", String.valueOf(sqNum));
                    break;
                case 0x87: // test
                    test = vLen >= 1 && (payload[vOff] & 0xFF) != 0;
                    info.putDpiField("test", String.valueOf(test));
                    break;
                case 0x88: // confRev
                    info.putDpiField("conf_rev", String.valueOf(uint(payload, vOff, vLen)));
                    break;
                case 0x8A: // numDatSetEntries
                    info.putDpiField("num_entries", String.valueOf(uint(payload, vOff, vLen)));
                    break;
                default:
                    break;
            }
            p = vOff + vLen;
        }

        // A GOOSE frame flagged test=true outside a maintenance window, or a
        // reset stNum, is suspicious - expose test as an exception-ish signal
        // but keep is_exception false (it is valid GOOSE); rules can decide.
        info.putDpiField("is_exception", "false");

        StringBuilder summary = new StringBuilder("GOOSE");
        if (goId != null) summary.append(": ").append(goId);
        if (stNum != null) summary.append(" · stNum=").append(stNum);
        if (sqNum != null) summary.append(" · sqNum=").append(sqNum);
        if (test != null) summary.append(" · test=").append(test);
        return summary.toString();
    }

    // --- BER / byte helpers -------------------------------------------------

    /**
     * Read a BER length at {@code off}. Returns the offset of the first content
     * byte and writes the length into {@code out[0]}, or -1 on malformed input.
     */
    private static int readLen(byte[] b, int off, int[] out) {
        if (off >= b.length) return -1;
        int first = b[off] & 0xFF;
        if ((first & 0x80) == 0) {        // short form
            out[0] = first;
            return off + 1;
        }
        int n = first & 0x7F;             // long form: n length-octets follow
        if (n == 0 || n > 4 || off + 1 + n > b.length) return -1;
        int len = 0;
        for (int i = 0; i < n; i++) {
            len = (len << 8) | (b[off + 1 + i] & 0xFF);
        }
        if (len < 0) return -1;
        out[0] = len;
        return off + 1 + n;
    }

    private static long uint(byte[] b, int off, int len) {
        long v = 0;
        for (int i = 0; i < len && i < 8; i++) {
            v = (v << 8) | (b[off + i] & 0xFF);
        }
        return v;
    }

    private static String str(byte[] b, int off, int len) {
        int n = Math.min(len, 128);
        return new String(b, off, n, StandardCharsets.UTF_8);
    }

    private static int u16be(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }
}
