package com.safetech.otshield.service.dpi;

import com.safetech.otshield.model.PacketInfo;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link IEC104Dissector}. IEC 60870-5-104 is the busiest protocol
 * in the live DPI stream, so the dissector decoding it is exercised here across all
 * three APCI frame formats (U / S / I) and the ASDU types that matter for intrusion
 * detection: control commands, system interrogation, and monitored measurements.
 *
 * <p>Hex payloads are built by hand from the IEC 60870-5-104 frame layout
 * (0x68, length, 4 control octets, then the ASDU).
 */
class IEC104DissectorTest {

    // Helper - convert a hex string ("68 04 07") into byte[]
    private static byte[] hex(String s) {
        String clean = s.replace(" ", "").replace("\n", "");
        int len = clean.length() / 2;
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = (byte) Integer.parseInt(clean.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    @Test
    void uFormat_startdtAct_isControl() {
        // APCI U-format: 0x68, len=4, control octet 0 = 0x07 (STARTDT act)
        byte[] payload = hex("68 04 07 00 00 00");
        PacketInfo info = new PacketInfo();

        String summary = IEC104Dissector.dissect(payload, 51000, 2404, info);

        assertNotNull(summary);
        assertTrue(summary.contains("STARTDT act"), summary);
        assertEquals("U", info.getDpiFields().get("apci_type"));
        assertEquals("STARTDT act", info.getDpiFields().get("u_function"));
        assertEquals("STARTDT act", info.getDpiFields().get("function_name"));
        assertEquals("control", info.getDpiFields().get("pdu_kind"));
        assertEquals("4", info.getDpiFields().get("apdu_length"));
    }

    @Test
    void sFormat_ack_parsesReceiveSeqAndIsNotPersisted() {
        // APCI S-format: control octet 0 low bits = 01; NR carried in octets 2-3.
        // c2=0x02 c3=0x00 -> NR = (0x0002) >> 1 = 1
        byte[] payload = hex("68 04 01 00 02 00");
        PacketInfo info = new PacketInfo();

        String summary = IEC104Dissector.dissect(payload, 2404, 51000, info);

        assertNotNull(summary);
        assertTrue(summary.contains("S-format"), summary);
        assertEquals("S", info.getDpiFields().get("apci_type"));
        assertEquals("1", info.getDpiFields().get("recv_seq"));
        // A pure ack is deliberately not turned into a persisted DPI event.
        assertNull(info.getDpiFields().get("function_name"));
        assertNull(info.getDpiFields().get("pdu_kind"));
    }

    @Test
    void iFormat_singleCommand_C_SC_NA_1_isWriteCommand() {
        // APCI I-format NS=0 NR=0, len=14.
        // ASDU: typeId=45 (C_SC_NA_1), VSQ=0x01 (1 object), COT=6 (activation),
        //       ORG=0, CA=1 (LE 01 00), IOA=100 (64 00 00), SCO=0x01 (ON).
        byte[] payload = hex("68 0E 00 00 00 00 2D 01 06 00 01 00 64 00 00 01");
        PacketInfo info = new PacketInfo();

        String summary = IEC104Dissector.dissect(payload, 51000, 2404, info);

        assertNotNull(summary);
        assertTrue(summary.contains("C_SC_NA_1"), summary);
        assertEquals("I", info.getDpiFields().get("apci_type"));
        assertEquals("45", info.getDpiFields().get("type_id"));
        assertEquals("45", info.getDpiFields().get("function_code"));
        assertEquals("C_SC_NA_1 Single command", info.getDpiFields().get("function_name"));
        assertEquals("6", info.getDpiFields().get("cot"));
        assertEquals("activation", info.getDpiFields().get("cot_name"));
        assertEquals("1", info.getDpiFields().get("common_address"));
        assertEquals("100", info.getDpiFields().get("ioa"));
        assertEquals("ON", info.getDpiFields().get("value"));
        assertEquals("true", info.getDpiFields().get("is_write"));
        assertEquals("true", info.getDpiFields().get("is_command"));
        assertEquals("write", info.getDpiFields().get("pdu_kind"));
        assertEquals("0", info.getDpiFields().get("send_seq"));
        assertEquals("0", info.getDpiFields().get("recv_seq"));
    }

    @Test
    void iFormat_interrogation_C_IC_NA_1_isControlNotWrite() {
        // ASDU: typeId=100 (C_IC_NA_1 interrogation), COT=6, CA=1, IOA=0, QOI=0x14.
        byte[] payload = hex("68 0E 00 00 00 00 64 01 06 00 01 00 00 00 00 14");
        PacketInfo info = new PacketInfo();

        String summary = IEC104Dissector.dissect(payload, 51000, 2404, info);

        assertNotNull(summary);
        assertTrue(summary.contains("C_IC_NA_1 Interrogation"), summary);
        assertEquals("100", info.getDpiFields().get("type_id"));
        assertEquals("C_IC_NA_1 Interrogation command", info.getDpiFields().get("function_name"));
        assertEquals("true", info.getDpiFields().get("is_command"));
        // System command (interrogation) is control, not a process write.
        assertEquals("control", info.getDpiFields().get("pdu_kind"));
        assertNull(info.getDpiFields().get("is_write"));
        assertEquals("0", info.getDpiFields().get("ioa"));
    }

    @Test
    void iFormat_measuredShortFloat_M_ME_NC_1_decodesValueAsMonitor() {
        // ASDU: typeId=13 (M_ME_NC_1), COT=3 (spontaneous), CA=1, IOA=100,
        //       value = 50.0f little-endian (bits 0x42480000 -> 00 00 48 42), QDS=0x00.
        byte[] payload = hex("68 12 00 00 00 00 0D 01 03 00 01 00 64 00 00 00 00 48 42 00");
        PacketInfo info = new PacketInfo();

        String summary = IEC104Dissector.dissect(payload, 2404, 51000, info);

        assertNotNull(summary);
        assertTrue(summary.contains("M_ME_NC_1"), summary);
        assertEquals("13", info.getDpiFields().get("type_id"));
        assertEquals("spontaneous", info.getDpiFields().get("cot_name"));
        assertEquals("50.0", info.getDpiFields().get("value"));
        // A measurement is monitored data, not a command.
        assertEquals("monitor", info.getDpiFields().get("pdu_kind"));
        assertNull(info.getDpiFields().get("is_command"));
        // Full, well-formed frame: declared APDU length matches the buffer.
        assertEquals("false", info.getDpiFields().get("apdu_length_mismatch"));
    }

    @Test
    void nonIec104_payload_returnsNull() {
        // A Modbus/TCP payload on a non-2404 port must not be mistaken for IEC-104.
        assertNull(IEC104Dissector.dissect(hex("00 01 00 00 00 06 11 03 00 6B 00 03"), 49152, 502, new PacketInfo()));
        // Too short to be an APCI frame.
        assertNull(IEC104Dissector.dissect(hex("68 04"), 51000, 2404, new PacketInfo()));
        // First octet is not the 0x68 start byte.
        assertNull(IEC104Dissector.dissect(hex("00 04 07 00 00 00"), 51000, 2404, new PacketInfo()));
    }
}
