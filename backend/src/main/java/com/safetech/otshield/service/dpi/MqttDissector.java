package com.safetech.otshield.service.dpi;

import com.safetech.otshield.model.PacketInfo;

import java.nio.charset.StandardCharsets;

/**
 * Deep-packet-inspection dissector for MQTT 3.1.1 / 5.0 over TCP (IANA port
 * 1883, plaintext). MQTT is the dominant IIoT pub/sub protocol on OT gateways
 * and edge brokers, so decoding the control-packet type (CONNECT / PUBLISH /
 * SUBSCRIBE / …), the published topic and CONNACK failures gives real
 * visibility into IIoT telemetry and command flows.
 *
 * <p>MQTT fixed header:
 * <pre>
 *   byte 0: [ packet type (4 bits) | flags (4 bits) ]
 *   bytes 1..: Remaining Length (1-4 bytes, 7-bit varint, high bit = continue)
 * </pre>
 *
 * <p>Only the plaintext 1883 port is handled; 8883 is TLS and opaque. Parsing
 * is bounds-checked and returns {@code null} on anything that is not a
 * plausible MQTT control packet - no fabricated fields.
 */
public final class MqttDissector {

    public static final int MQTT_TCP_PORT = 1883;

    private MqttDissector() {
        // Utility class
    }

    public static String dissect(byte[] payload, int srcPort, int dstPort, PacketInfo info) {
        if (payload == null || info == null || payload.length < 2) {
            return null;
        }
        int b0 = payload[0] & 0xFF;
        int type = (b0 >> 4) & 0x0F;
        int flags = b0 & 0x0F;
        if (type < 1 || type > 15) {
            return null;   // 0 is reserved; nibble is always 1..15 for real MQTT
        }

        // Remaining Length: 7-bit varint, up to 4 bytes.
        long remaining = 0;
        int mult = 1;
        int off = 1;
        int lenBytes = 0;
        while (off < payload.length && lenBytes < 4) {
            int enc = payload[off] & 0xFF;
            remaining += (long) (enc & 0x7F) * mult;
            off++;
            lenBytes++;
            if ((enc & 0x80) == 0) break;
            mult *= 128;
        }
        // The varint must have terminated (last byte high bit clear) within 4
        // bytes - otherwise this is not a valid MQTT fixed header.
        if (lenBytes == 0 || (payload[off - 1] & 0x80) != 0) {
            return null;
        }
        int varHeaderStart = off;

        info.putDpiField("function_code", String.valueOf(type));
        info.putDpiField("function_name", typeName(type));
        info.putDpiField("remaining_length", String.valueOf(remaining));
        boolean toBroker = dstPort == MQTT_TCP_PORT && srcPort != MQTT_TCP_PORT;
        info.putDpiField("direction", toBroker ? "request" : "response");

        StringBuilder summary = new StringBuilder("MQTT: ").append(typeName(type));
        boolean isException = false;

        switch (type) {
            case 3: { // PUBLISH - carries a topic (and QoS in flags)
                int qos = (flags >> 1) & 0x03;
                info.putDpiField("qos", String.valueOf(qos));
                info.putDpiField("pdu_kind", "write");
                info.putDpiField("is_write", "true");
                if (varHeaderStart + 2 <= payload.length) {
                    int topicLen = ((payload[varHeaderStart] & 0xFF) << 8) | (payload[varHeaderStart + 1] & 0xFF);
                    int topicStart = varHeaderStart + 2;
                    if (topicLen > 0 && topicStart + topicLen <= payload.length && topicLen <= 256) {
                        String topic = new String(payload, topicStart, topicLen, StandardCharsets.UTF_8);
                        info.putDpiField("topic", topic);
                        summary.append(" · topic=").append(topic).append(" · qos=").append(qos);
                    }
                }
                break;
            }
            case 8:   // SUBSCRIBE
            case 10:  // UNSUBSCRIBE
                info.putDpiField("pdu_kind", "read");
                info.putDpiField("is_write", "false");
                break;
            case 2: { // CONNACK - second byte is the return / reason code
                info.putDpiField("pdu_kind", "other");
                info.putDpiField("is_write", "false");
                if (varHeaderStart + 2 <= payload.length) {
                    int returnCode = payload[varHeaderStart + 1] & 0xFF;
                    info.putDpiField("return_code", String.format("0x%02X", returnCode));
                    if (returnCode != 0) {
                        isException = true;
                        info.putDpiField("return_code_name", connackName(returnCode));
                        summary.append(" · REFUSED (").append(connackName(returnCode)).append(")");
                    }
                }
                break;
            }
            default:
                info.putDpiField("pdu_kind", "other");
                info.putDpiField("is_write", "false");
                break;
        }

        info.putDpiField("is_exception", String.valueOf(isException));
        return summary.toString();
    }

    public static String typeName(int type) {
        switch (type) {
            case 1:  return "CONNECT";
            case 2:  return "CONNACK";
            case 3:  return "PUBLISH";
            case 4:  return "PUBACK";
            case 5:  return "PUBREC";
            case 6:  return "PUBREL";
            case 7:  return "PUBCOMP";
            case 8:  return "SUBSCRIBE";
            case 9:  return "SUBACK";
            case 10: return "UNSUBSCRIBE";
            case 11: return "UNSUBACK";
            case 12: return "PINGREQ";
            case 13: return "PINGRESP";
            case 14: return "DISCONNECT";
            case 15: return "AUTH";
            default: return "Type " + type;
        }
    }

    private static String connackName(int code) {
        switch (code) {
            case 0x01: return "Unacceptable Protocol Version";
            case 0x02: return "Identifier Rejected";
            case 0x03: return "Server Unavailable";
            case 0x04: return "Bad Username or Password";
            case 0x05: return "Not Authorized";
            default:   return String.format("Refused 0x%02X", code);
        }
    }
}
