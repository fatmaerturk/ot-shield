package com.safetech.otshield.service.dpi;

import com.safetech.otshield.model.PacketInfo;

import java.nio.charset.StandardCharsets;

/**
 * Deep-packet-inspection dissector for the OPC UA binary transport (UACP) over
 * TCP (IANA port 4840). OPC UA is the modern OT/IT convergence protocol, so
 * surfacing the connection-protocol messages (Hello / Acknowledge /
 * OpenSecureChannel / Message / CloseSecureChannel) and transport Errors gives
 * real visibility into OPC UA sessions and failures.
 *
 * <p>OPC UA connection-protocol message header (8 bytes):
 * <pre>
 *   bytes 0-2: MessageType ("HEL","ACK","OPN","MSG","CLO","ERR") - ASCII
 *   byte  3  : ChunkType  ('F' final, 'C' intermediate, 'A' abort)
 *   bytes 4-7: MessageSize (uint32, little-endian, whole message incl. header)
 * </pre>
 *
 * <p>The application-layer service inside a secured {@code MSG} chunk is not
 * decoded (it may be signed/encrypted); the dissector reports the transport
 * message type honestly and parses the {@code ERR} status code. Bounds-checked;
 * returns {@code null} on anything that is not a recognisable UACP header.
 */
public final class OpcUaDissector {

    public static final int OPCUA_TCP_PORT = 4840;
    private static final int HEADER_LEN = 8;

    private OpcUaDissector() {
        // Utility class
    }

    public static String dissect(byte[] payload, int srcPort, int dstPort, PacketInfo info) {
        if (payload == null || info == null || payload.length < HEADER_LEN) {
            return null;
        }
        String msgType = new String(payload, 0, 3, StandardCharsets.US_ASCII);
        String name = messageTypeName(msgType);
        if (name == null) {
            return null;   // not an OPC UA UACP message type
        }
        int chunkType = payload[3] & 0xFF;
        if (chunkType != 'F' && chunkType != 'C' && chunkType != 'A') {
            return null;   // invalid chunk type -> not UACP
        }
        long msgSize = u32le(payload, 4);
        if (msgSize < HEADER_LEN) {
            return null;   // message size must cover at least the header
        }

        info.putDpiField("function_code", msgType);
        info.putDpiField("function_name", name);
        info.putDpiField("chunk_type", String.valueOf((char) chunkType));
        info.putDpiField("message_size", String.valueOf(msgSize));
        boolean toServer = dstPort == OPCUA_TCP_PORT && srcPort != OPCUA_TCP_PORT;
        info.putDpiField("direction", toServer ? "request" : "response");
        info.putDpiField("is_write", "false");
        info.putDpiField("pdu_kind", "other");

        StringBuilder summary = new StringBuilder("OPC UA: ").append(name);

        boolean isException = false;
        if ("ERR".equals(msgType) && payload.length >= HEADER_LEN + 4) {
            long errorCode = u32le(payload, HEADER_LEN);
            isException = true;
            info.putDpiField("error_code", String.format("0x%08X", errorCode));
            summary.append(" · error=").append(String.format("0x%08X", errorCode));
        }
        info.putDpiField("is_exception", String.valueOf(isException));

        return summary.toString();
    }

    public static String messageTypeName(String type) {
        switch (type) {
            case "HEL": return "Hello";
            case "ACK": return "Acknowledge";
            case "ERR": return "Error";
            case "RHE": return "ReverseHello";
            case "OPN": return "OpenSecureChannel";
            case "CLO": return "CloseSecureChannel";
            case "MSG": return "Message";
            default:    return null;
        }
    }

    private static long u32le(byte[] b, int off) {
        return (b[off] & 0xFFL) | ((b[off + 1] & 0xFFL) << 8)
                | ((b[off + 2] & 0xFFL) << 16) | ((b[off + 3] & 0xFFL) << 24);
    }
}
