package com.mado3ein.snibypass;

import org.json.JSONObject;
import org.junit.Test;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntSupplier;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class SplitRoutingTest {
    @Test
    public void selectedDestinationsDoNotQueryDnsOrFallBackWhenWarpIsDown() throws Exception {
        AtomicInteger dnsCalls = new AtomicInteger();
        RelayService relay = start((host, timeout, port) -> {
            dnsCalls.incrementAndGet();
            return null;
        }, () -> -1);
        try {
            assertEquals(4, connect(relay, "WWW.Instagram.com.", 443));
            assertEquals(4, connect(relay, "149.154.167.50", 443));
            assertEquals(0, dnsCalls.get());
        } finally {
            relay.stop();
        }
    }

    @Test
    public void selectedHostnameUsesWarpForDnsAndPassesOnlyIpToWarpSocks() throws Exception {
        try (ServerSocket proxy = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            proxy.setSoTimeout(4000);
            AtomicInteger dnsPort = new AtomicInteger(-1);
            RelayService relay = start((host, timeout, port) -> {
                dnsPort.set(port);
                return "203.0.113.42";
            }, proxy::getLocalPort);
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try {
                Future<Socks5.Request> request = worker.submit(() -> {
                    try (Socket client = proxy.accept()) {
                        client.setSoTimeout(4000);
                        Socks5.Request req = Socks5.readRequest(client);
                        Socks5.sendReply(client, 0);
                        return req;
                    }
                });
                assertEquals(0, connect(relay, "www.instagram.com", 443));
                assertEquals(proxy.getLocalPort(), dnsPort.get());
                Socks5.Request req = request.get(4, TimeUnit.SECONDS);
                assertEquals("203.0.113.42", req.host);
                assertEquals(443, req.port);
                assertTrue(!req.isDomain);
            } finally {
                relay.stop();
                worker.shutdownNow();
            }
        }
    }

    @Test
    public void unlistedHostIsCheckedAgainstIpRulesAfterEncryptedDns() throws Exception {
        AtomicInteger dnsPort = new AtomicInteger(0);
        AtomicInteger warpChecks = new AtomicInteger();
        RelayService relay = start((host, timeout, port) -> {
            dnsPort.set(port);
            return "149.154.167.50";
        }, () -> {
            warpChecks.incrementAndGet();
            return -1;
        });
        try {
            assertEquals(4, connect(relay, "example.com", 443));
            assertEquals(-1, dnsPort.get());
            assertEquals(1, warpChecks.get());
        } finally {
            relay.stop();
        }
    }

    @Test
    public void ordinaryHostnameUsesDirectPathEvenWhenWarpIsUnavailable() throws Exception {
        try (ServerSocket endpoint = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.2"))) {
            endpoint.setSoTimeout(4000);
            RelayService relay = start((host, timeout, port) -> {
                assertEquals(-1, port);
                return "127.0.0.2";
            }, () -> {
                fail("ordinary route should not need WARP readiness");
                return -1;
            });
            try {
                assertEquals(0, connect(relay, "example.com", endpoint.getLocalPort()));
                try (Socket accepted = endpoint.accept()) {
                    assertTrue(accepted.isConnected());
                }
            } finally {
                relay.stop();
            }
        }
    }

    @Test
    public void rejectsMissingDnsPoisonedDnsAndPlainTcpDns() throws Exception {
        AtomicInteger dnsCalls = new AtomicInteger();
        RelayService relay = start((host, timeout, port) -> {
            dnsCalls.incrementAndGet();
            return "poison.test".equals(host) ? "10.10.34.35" : null;
        }, () -> -1);
        try {
            assertEquals(4, connect(relay, "missing.test", 443));
            assertEquals(4, connect(relay, "poison.test", 443));
            assertEquals(4, connect(relay, "10.10.34.35", 443));
            assertEquals(2, connect(relay, "1.1.1.1", 53));
            assertEquals(2, dnsCalls.get());
        } finally {
            relay.stop();
        }
    }

    @Test
    public void strictDohIgnoresPoisonedAndTruncatedAnswers() throws Exception {
        String poisoned = "{\"type\":1,\"data\":\"10.10.34.35\"}";
        String usable = "{\"type\":1,\"data\":\"203.0.113.42\"}";
        assertNull(Tester.firstUsableARecord(new JSONObject("{\"Status\":0,\"Answer\":[" + poisoned + "]}")));
        assertEquals("203.0.113.42", Tester.firstUsableARecord(new JSONObject(
                "{\"Status\":0,\"Answer\":[" + poisoned + "," + usable + "]}")));
        assertNull(Tester.firstUsableARecord(new JSONObject(
                "{\"Status\":0,\"TC\":true,\"Answer\":[" + usable + "]}")));
    }

    private static RelayService start(RelayService.DomainResolver resolver, IntSupplier warpPort)
            throws IOException {
        Config cfg = new Config();
        cfg.VPN_DIRECT_MODE = true;
        cfg.LISTEN_HOST = "127.0.0.1";
        cfg.LISTEN_PORT = 0;
        cfg.METHOD = "off";
        RelayService relay = new RelayService(cfg, new TargetPool(Collections.emptyList()), resolver, warpPort);
        relay.start();
        return relay;
    }

    private static int connect(RelayService relay, String host, int port) throws IOException {
        try (Socket sock = new Socket("127.0.0.1", relay.getLocalPort())) {
            sock.setSoTimeout(4000);
            DataInputStream in = new DataInputStream(sock.getInputStream());
            OutputStream out = sock.getOutputStream();
            out.write(new byte[]{5, 1, 0});
            out.flush();
            assertEquals(5, in.readUnsignedByte());
            assertEquals(0, in.readUnsignedByte());
            Long ipv4 = Config.parseIpv4(host);
            if (ipv4 != null) {
                out.write(new byte[]{5, 1, 0, 1});
                for (int shift = 24; shift >= 0; shift -= 8) out.write((int) (ipv4 >>> shift));
            } else {
                byte[] name = host.getBytes(StandardCharsets.US_ASCII);
                out.write(new byte[]{5, 1, 0, 3, (byte) name.length});
                out.write(name);
            }
            out.write(port >>> 8);
            out.write(port);
            out.flush();
            byte[] reply = new byte[10];
            in.readFully(reply);
            assertEquals(5, reply[0]);
            return reply[1] & 255;
        }
    }
}
