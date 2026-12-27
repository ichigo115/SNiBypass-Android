package com.mado3ein.snibypass;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

/** Shared helpers for the JVM unit tests (no Android dependencies). */
final class TestFixtures {

    private TestFixtures() {
    }

    /** Builds a syntactically valid TLS 1.2 ClientHello record with a host_name SNI extension. */
    static byte[] clientHelloWithSni(String host) {
        return clientHelloWithSni(host, 0);
    }

    /**
     * Same as {@link #clientHelloWithSni(String)} but inserts a padding
     * extension of {@code paddingBytes} zero bytes before the SNI extension, so
     * the SNI sits deep inside a realistically large (TLS 1.3-sized) hello.
     */
    static byte[] clientHelloWithSni(String host, int paddingBytes) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        // legacy_version TLS 1.2
        body.write(0x03);
        body.write(0x03);
        // random
        for (int i = 0; i < 32; i++) {
            body.write(i + 1);
        }
        // session id (empty)
        body.write(0x00);
        // cipher suites (one suite)
        body.write(0x00);
        body.write(0x02);
        body.write(0x13);
        body.write(0x01);
        // compression methods (null)
        body.write(0x01);
        body.write(0x00);

        ByteArrayOutputStream extensions = new ByteArrayOutputStream();
        if (paddingBytes > 0) {
            // extension: padding (type 21) full of zeros, before the SNI
            extensions.write(0x00);
            extensions.write(0x15);
            extensions.write((paddingBytes >> 8) & 0xff);
            extensions.write(paddingBytes & 0xff);
            for (int i = 0; i < paddingBytes; i++) {
                extensions.write(0x00);
            }
        }
        byte[] hostBytes = host.getBytes(StandardCharsets.US_ASCII);
        int sniExtLen = 2 + 1 + 2 + hostBytes.length;
        // extension: server_name
        extensions.write(0x00);
        extensions.write(0x00);
        extensions.write((sniExtLen >> 8) & 0xff);
        extensions.write(sniExtLen & 0xff);
        int listLen = 1 + 2 + hostBytes.length;
        extensions.write((listLen >> 8) & 0xff);
        extensions.write(listLen & 0xff);
        extensions.write(0x00); // name_type host_name
        extensions.write((hostBytes.length >> 8) & 0xff);
        extensions.write(hostBytes.length & 0xff);
        extensions.write(hostBytes, 0, hostBytes.length);
        // extension: supported_versions (after SNI, must stay untouched)
        extensions.write(0x00);
        extensions.write(0x2b);
        extensions.write(0x00);
        extensions.write(0x03);
        extensions.write(0x02);
        extensions.write(0x03);
        extensions.write(0x04);

        byte[] extBytes = extensions.toByteArray();
        body.write((extBytes.length >> 8) & 0xff);
        body.write(extBytes.length & 0xff);
        body.write(extBytes, 0, extBytes.length);

        byte[] bodyBytes = body.toByteArray();
        ByteArrayOutputStream record = new ByteArrayOutputStream();
        record.write(0x16); // handshake
        record.write(0x03);
        record.write(0x01); // record version TLS 1.0
        int recordLen = 4 + bodyBytes.length;
        record.write((recordLen >> 8) & 0xff);
        record.write(recordLen & 0xff);
        record.write(0x01); // ClientHello
        record.write((bodyBytes.length >> 16) & 0xff);
        record.write((bodyBytes.length >> 8) & 0xff);
        record.write(bodyBytes.length & 0xff);
        record.write(bodyBytes, 0, bodyBytes.length);
        return record.toByteArray();
    }

    static byte[] concat(List<Shard.Segment> segments) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (Shard.Segment s : segments) {
            out.write(s.data, 0, s.data.length);
        }
        return out.toByteArray();
    }

    static int[] prefixChunkSizes(List<Shard.Segment> segments) {
        int[] sizes = new int[segments.size()];
        for (int i = 0; i < sizes.length; i++) {
            sizes[i] = segments.get(i).data.length;
        }
        return sizes;
    }
}
