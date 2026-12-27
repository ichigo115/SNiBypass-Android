package com.mado3ein.snibypass;

import java.nio.charset.StandardCharsets;

/**
 * TLS ClientHello parser. The shard methods never modify the ClientHello; they
 * only locate the SNI span so the fragmented prefix knows where to end.
 */
public final class Tls {

    public static final int TLS_HANDSHAKE = 0x16;
    public static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    public static final int EXT_SERVER_NAME = 0x0000;
    public static final int NAME_TYPE_HOST = 0x00;

    public static final class HelloInfo {
        public final String sni;
        public final int sniStart;
        public final int sniEnd;
        public final int recordLen;
        public final int helloLen;

        HelloInfo(String sni, int sniStart, int sniEnd, int recordLen, int helloLen) {
            this.sni = sni;
            this.sniStart = sniStart;
            this.sniEnd = sniEnd;
            this.recordLen = recordLen;
            this.helloLen = helloLen;
        }
    }

    private Tls() {
    }

    private static int u16(byte[] data, int off) {
        return ((data[off] & 0xff) << 8) | (data[off + 1] & 0xff);
    }

    private static int u24(byte[] data, int off) {
        return ((data[off] & 0xff) << 16) | ((data[off + 1] & 0xff) << 8) | (data[off + 2] & 0xff);
    }

    /**
     * Parses a complete, single-record TLS ClientHello. Returns null when the
     * payload is not a full ClientHello with a host_name SNI extension.
     */
    public static HelloInfo parseClientHello(byte[] data) {
        if (data == null || data.length < 5 + 4 + 2 + 32 + 1) {
            return null;
        }
        if ((data[0] & 0xff) != TLS_HANDSHAKE || (data[1] & 0xff) != 0x03) {
            return null;
        }
        int recordLen = u16(data, 3);
        int recordEnd = 5 + recordLen;
        if (recordEnd > data.length) {
            return null;
        }
        if ((data[5] & 0xff) != HANDSHAKE_CLIENT_HELLO) {
            return null;
        }
        int helloLen = u24(data, 6);
        if (9 + helloLen > recordEnd) {
            return null;
        }

        int pos = 9 + 2 + 32; // legacy_version + random
        if (pos >= recordEnd) {
            return null;
        }
        int sessionIdLen = data[pos] & 0xff;
        pos += 1 + sessionIdLen;
        if (pos + 2 > recordEnd) {
            return null;
        }
        int cipherLen = u16(data, pos);
        pos += 2 + cipherLen;
        if (pos + 1 > recordEnd) {
            return null;
        }
        int compressionLen = data[pos] & 0xff;
        pos += 1 + compressionLen;
        if (pos + 2 > recordEnd) {
            return null;
        }
        int extensionsLen = u16(data, pos);
        int extensionsStart = pos + 2;
        int extensionsEnd = Math.min(extensionsStart + extensionsLen, recordEnd);
        pos = extensionsStart;

        while (pos + 4 <= extensionsEnd) {
            int extType = u16(data, pos);
            int extLen = u16(data, pos + 2);
            int extBody = pos + 4;
            if (extBody + extLen > extensionsEnd) {
                return null;
            }
            if (extType == EXT_SERVER_NAME) {
                if (extLen < 5) {
                    return null;
                }
                int listLen = u16(data, extBody);
                int nameType = data[extBody + 2] & 0xff;
                if (nameType != NAME_TYPE_HOST || listLen < 3) {
                    return null;
                }
                int nameLen = u16(data, extBody + 3);
                int nameStart = extBody + 5;
                int nameEnd = nameStart + nameLen;
                if (nameEnd > extBody + extLen || nameEnd > recordEnd) {
                    return null;
                }
                for (int i = nameStart; i < nameEnd; i++) {
                    if ((data[i] & 0xff) > 0x7f) {
                        return null; // SNI must be ASCII
                    }
                }
                String sni = new String(data, nameStart, nameLen, StandardCharsets.US_ASCII);
                return new HelloInfo(sni, nameStart, nameEnd, recordLen, helloLen);
            }
            pos = extBody + extLen;
        }
        return null;
    }

    public static String readSni(byte[] payload) {
        HelloInfo info = parseClientHello(payload);
        return info == null ? null : info.sni;
    }
}
