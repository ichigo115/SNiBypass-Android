package com.mado3ein.snibypass;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

/**
 * Minimal RFC-1928 SOCKS5 server + client helper.
 * Server side accepts TCP CONNECT from hev-socks5-tunnel (and rejects UDP ASSOCIATE
 * so QUIC falls back cleanly to TCP/TLS). Client side chains to local ciadpi.
 */
public final class Socks5 {

    public static final class Request {
        public final String host;
        public final int port;
        public final boolean isDomain;

        Request(String host, int port, boolean isDomain) {
            this.host = host;
            this.port = port;
            this.isDomain = isDomain;
        }

        public String label() {
            return host + ":" + port;
        }
    }

    public static final class ProxyConnectException extends IOException {
        public final int replyCode;

        public ProxyConnectException(int replyCode, String message) {
            super(message);
            this.replyCode = replyCode;
        }
    }

    private Socks5() {
    }

    /** Reads SOCKS5 greeting and TCP CONNECT request. Returns null on mismatch/UDP. */
    public static Request readRequest(Socket client) throws IOException {
        DataInputStream in = new DataInputStream(client.getInputStream());
        OutputStream out = client.getOutputStream();

        int ver = in.readUnsignedByte();
        if (ver != 0x05) {
            return null;
        }
        int nMethods = in.readUnsignedByte();
        byte[] methods = new byte[nMethods];
        in.readFully(methods);

        out.write(new byte[]{0x05, 0x00});
        out.flush();

        int reqVer = in.readUnsignedByte();
        int cmd = in.readUnsignedByte();
        in.readUnsignedByte(); // RSV
        int atyp = in.readUnsignedByte();
        if (reqVer != 0x05 || cmd != 0x01) {
            // Reject UDP ASSOCIATE (0x03) so QUIC on UDP:443 falls back to TCP/TLS.
            sendReply(client, 0x07);
            return null;
        }

        String host;
        boolean isDomain = false;
        if (atyp == 0x01) {
            byte[] addr = new byte[4];
            in.readFully(addr);
            host = InetAddress.getByAddress(addr).getHostAddress();
        } else if (atyp == 0x03) {
            int len = in.readUnsignedByte();
            byte[] dom = new byte[len];
            in.readFully(dom);
            host = new String(dom, StandardCharsets.US_ASCII);
            isDomain = true;
        } else if (atyp == 0x04) {
            byte[] addr = new byte[16];
            in.readFully(addr);
            host = InetAddress.getByAddress(addr).getHostAddress();
        } else {
            sendReply(client, 0x08);
            return null;
        }

        int port = in.readUnsignedShort();
        return new Request(host, port, isDomain);
    }

    public static void sendReply(Socket client, int rep) {
        try {
            OutputStream out = client.getOutputStream();
            out.write(new byte[]{0x05, (byte) rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0});
            out.flush();
        } catch (IOException ignored) {
            // client already closed
        }
    }

    /**
     * Connects to a local SOCKS5 proxy without resolving the target on the client.
     * Send pre-resolved IPs to L4 usque and ciadpi.
     */
    public static Socket connectViaSocks5(String proxyHost, int proxyPort,
                                          String destIp, int destPort,
                                          int timeoutMs) throws IOException {
        return connectViaSocks5(new Socket(), proxyHost, proxyPort, destIp, destPort, timeoutMs, timeoutMs);
    }

    // A caller-owned socket lets the WARP supervisor cancel an in-flight readiness probe.
    static Socket connectViaSocks5(Socket sock, String proxyHost, int proxyPort,
                                  String destIp, int destPort, int connectMs, int readMs) throws IOException {
        boolean ok = false;
        String stage = "local TCP connect";
        try {
            sock.setTcpNoDelay(true);
            sock.setKeepAlive(true);
            sock.connect(new InetSocketAddress(proxyHost, proxyPort), connectMs);
            sock.setSoTimeout(readMs);

            OutputStream out = sock.getOutputStream();
            DataInputStream in = new DataInputStream(sock.getInputStream());

            // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
            stage = "SOCKS5 greeting";
            out.write(new byte[]{0x05, 0x01, 0x00});
            out.flush();
            int v = in.readUnsignedByte();
            int m = in.readUnsignedByte();
            if (v != 0x05 || m != 0x00) {
                throw new IOException("SOCKS5 handshake rejected (" + v + "/" + m + ")");
            }

            // CONNECT request using IPv4 if valid, otherwise DOMAIN
            stage = "SOCKS5 CONNECT";
            Long ipv4 = Config.parseIpv4(destIp);
            if (ipv4 != null) {
                byte[] req = new byte[]{
                        0x05, 0x01, 0x00, 0x01,
                        (byte) ((ipv4 >> 24) & 0xFF),
                        (byte) ((ipv4 >> 16) & 0xFF),
                        (byte) ((ipv4 >> 8) & 0xFF),
                        (byte) (ipv4 & 0xFF),
                        (byte) ((destPort >> 8) & 0xFF),
                        (byte) (destPort & 0xFF)
                };
                out.write(req);
            } else if (destIp.indexOf(':') >= 0 && destIp.matches("[0-9A-Fa-f:.]+")) {
                // Java parses a colon-containing literal without doing name lookup.
                byte[] addr = InetAddress.getByName(destIp).getAddress();
                out.write(new byte[]{0x05, 0x01, 0x00, (byte) (addr.length == 16 ? 0x04 : 0x01)});
                out.write(addr);
                out.write((destPort >> 8) & 0xFF);
                out.write(destPort & 0xFF);
            } else {
                byte[] dom = destIp.getBytes(StandardCharsets.US_ASCII);
                if (dom.length < 1 || dom.length > 255) throw new IOException("Invalid SOCKS5 hostname");
                byte[] req = new byte[7 + dom.length];
                req[0] = 0x05;
                req[1] = 0x01;
                req[2] = 0x00;
                req[3] = 0x03;
                req[4] = (byte) dom.length;
                System.arraycopy(dom, 0, req, 5, dom.length);
                req[5 + dom.length] = (byte) ((destPort >> 8) & 0xFF);
                req[6 + dom.length] = (byte) (destPort & 0xFF);
                out.write(req);
            }
            out.flush();

            int rv = in.readUnsignedByte();
            int rep = in.readUnsignedByte();
            in.readUnsignedByte(); // RSV
            int atyp = in.readUnsignedByte();
            if (atyp == 0x01) {
                in.readFully(new byte[4]);
            } else if (atyp == 0x03) {
                int len = in.readUnsignedByte();
                in.readFully(new byte[len]);
            } else if (atyp == 0x04) {
                in.readFully(new byte[16]);
            }
            in.readUnsignedShort(); // BND.PORT

            if (rv != 0x05 || rep != 0x00) {
                throw new ProxyConnectException(rep, describeReply(rep));
            }
            sock.setSoTimeout(0);
            ok = true;
            return sock;
        } catch (SocketTimeoutException e) {
            SocketTimeoutException tagged = new SocketTimeoutException(stage + " timed out");
            tagged.initCause(e);
            throw tagged;
        } finally {
            if (!ok) {
                try {
                    sock.close();
                } catch (IOException ignored) {
                    // ignore
                }
            }
        }
    }

    public static String describeReply(int rep) {
        switch (rep) {
            case 0x01: return "general SOCKS failure";
            case 0x02: return "connection not allowed";
            case 0x03: return "network unreachable";
            case 0x04: return "host unreachable (احتمال فیلتر IP)";
            case 0x05: return "connection refused (رد اتصال TCP)";
            case 0x06: return "TTL expired";
            case 0x07: return "command not supported";
            default: return "SOCKS error 0x" + Integer.toHexString(rep);
        }
    }
}
