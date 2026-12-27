package com.mado3ein.snibypass;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class RelayServiceTest {

    private final List<RelayService> started = new ArrayList<>();
    private final List<EchoServer> servers = new ArrayList<>();

    @Before
    public void resetLog() {
        LogBus.clear();
        LogBus.setMinLevel("debug");
    }

    @After
    public void cleanup() {
        for (RelayService r : started) {
            r.stop();
        }
        started.clear();
        for (EchoServer s : servers) {
            s.close();
        }
        servers.clear();
    }

    private EchoServer echoServer() throws IOException {
        EchoServer s = new EchoServer();
        servers.add(s);
        return s;
    }

    private static Config baseConfig(int targetPort, String method) {
        Config cfg = new Config();
        cfg.LISTEN_HOST = "127.0.0.1";
        cfg.LISTEN_PORT = 0;
        cfg.TARGET_PORT = targetPort;
        cfg.METHOD = method;
        cfg.TARGET_IPS = new ArrayList<>(Collections.singletonList("127.0.0.1:" + targetPort));
        cfg.TARGET_IP = "127.0.0.1";
        cfg.HEALTH_INTERVAL = 0;
        cfg.AUTO_UPDATE_ON_START = false;
        cfg.UPDATE_SOURCES = new ArrayList<>();
        cfg.CONNECT_TIMEOUT = 2.0;
        cfg.CONNECT_RETRIES = 1;
        cfg.PROBE_TIMEOUT = 0.5;
        cfg.COOLDOWN_SECONDS = 30;
        cfg.SHARD_DELAY_MIN_MS = 0.2;
        cfg.SHARD_DELAY_MAX_MS = 0.6;
        cfg.normalize();
        return cfg;
    }

    private static RelayService startRelay(Config cfg) throws IOException {
        TargetPool pool = new TargetPool(TargetPool.makeTargets(cfg.TARGET_IPS, cfg.TARGET_PORT));
        RelayService relay = new RelayService(cfg, pool);
        relay.start();
        return relay;
    }

    private static String uniquePayload() {
        byte[] raw = TestFixtures.clientHelloWithSni("www.google.com");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(12, raw.length); i++) {
            sb.append((char) (raw[i] & 0xff));
        }
        return sb.toString();
    }

    @Test
    public void echoThroughRelayInOffMode() throws Exception {
        EchoServer echo = echoServer();
        Config cfg = baseConfig(echo.port(), "off");
        RelayService relay = startRelay(cfg);
        started.add(relay);

        assertTrue(relay.isRunning());
        int port = relay.getLocalPort();
        assertTrue(port > 0);
        assertTrue(echo.awaitAccepted(1, 5000));

        String message = "hello-through-relay";
        try (Socket client = new Socket("127.0.0.1", port)) {
            client.setSoTimeout(5000);
            client.setTcpNoDelay(true);
            client.getOutputStream().write(message.getBytes("ISO-8859-1"));
            client.getOutputStream().flush();
            byte[] got = readFully(client.getInputStream(), message.length(), 5000);
            assertEquals(message, new String(got, "ISO-8859-1"));
        }

        RelayService.Snapshot snap = waitFor(relay, 4000, s -> s.connections == 1 && s.active == 0
                && s.bytesUp == message.length() && s.bytesDown == message.length());
        assertTrue("bytes did not flow: up=" + snap.bytesUp + " down=" + snap.bytesDown,
                snap.bytesUp == message.length() && snap.bytesDown == message.length());
        assertEquals(0, snap.failedConns);
        assertEquals(0, snap.shardChunks);
        assertEquals(1, snap.targetsTotal);
        assertEquals("off", snap.method);
        assertEquals("127.0.0.1:" + port, snap.listen);
        assertTrue(snap.uptime >= 0.0);
    }

    @Test
    public void failsOverToNextTargetAndCoolsDownBadOne() throws Exception {
        EchoServer echo = echoServer();
        int deadPort = freePort();
        Config cfg = baseConfig(echo.port(), "off");
        cfg.TARGET_IPS = new ArrayList<>(Arrays.asList("127.0.0.1:" + deadPort, "127.0.0.1:" + echo.port()));
        cfg.TARGET_IP = "127.0.0.1";
        cfg.CONNECT_RETRIES = 2;
        cfg.CONNECT_TIMEOUT = 0.6;
        cfg.normalize();
        RelayService relay = startRelay(cfg);
        started.add(relay);

        // Wait for the startup health probe, then pretend the dead target was
        // healthy until now so the relay picks it first and has to fail over.
        RelayService.Snapshot primed = waitFor(relay, 4000, s -> s.targetsTested == 2);
        assertEquals("startup probe should test both targets", 2, primed.targetsTested);
        TargetPool.Target dead = relay.getPool().targets().get(0);
        assertEquals("127.0.0.1:" + deadPort, dead.key());
        relay.getPool().markOk(dead, 0.0);

        String message = "failover-payload";
        try (Socket client = new Socket("127.0.0.1", relay.getLocalPort())) {
            client.setSoTimeout(6000);
            client.getOutputStream().write(message.getBytes("ISO-8859-1"));
            client.getOutputStream().flush();
            byte[] got = readFully(client.getInputStream(), message.length(), 6000);
            assertEquals(message, new String(got, "ISO-8859-1"));
        }

        RelayService.Snapshot snap = waitFor(relay, 4000, s -> s.failovers >= 1);
        assertTrue("expected at least one failover, got " + snap.failovers, snap.failovers >= 1);
        assertEquals(0, snap.failedConns);
        List<TargetPool.Row> rows = relay.getPool().rows();
        assertEquals(2, rows.size());
        assertEquals("127.0.0.1:" + deadPort, rows.get(0).target);
        assertTrue("dead target should be cooling: " + rows.get(0).status, rows.get(0).status.startsWith("cool"));
        assertEquals("online", rows.get(1).status);
        assertTrue(rows.get(1).latencyMs != null && rows.get(1).latencyMs >= 0);

        // A second connection uses the healthy target directly (no new failover).
        long before = relay.snapshot().failovers;
        try (Socket client = new Socket("127.0.0.1", relay.getLocalPort())) {
            client.setSoTimeout(5000);
            client.getOutputStream().write("again".getBytes("ISO-8859-1"));
            client.getOutputStream().flush();
            assertEquals("again", new String(readFully(client.getInputStream(), 5, 5000), "ISO-8859-1"));
        }
        RelayService.Snapshot after = waitFor(relay, 3000, s -> s.connections == 2 && s.active == 0);
        assertEquals(before, after.failovers);
        assertEquals(0, after.failedConns);
    }

    @Test
    public void hedgedConnectDoesNotWaitForSlowTarget() throws Exception {
        EchoServer echo = echoServer();
        int blackholePort = freePort();
        Config cfg = baseConfig(echo.port(), "off");
        cfg.TARGET_IPS = new ArrayList<>(Arrays.asList(
                "127.0.0.1:" + blackholePort, "127.0.0.1:" + echo.port()));
        cfg.CONNECT_RETRIES = 2;
        cfg.CONNECT_TIMEOUT = 4.0;
        cfg.normalize();
        TargetPool pool = new TargetPool(TargetPool.makeTargets(cfg.TARGET_IPS, cfg.TARGET_PORT));
        RelayService relay = new RelayService(cfg, pool);
        AtomicInteger blackholeAttempts = new AtomicInteger();
        relay.setConnector((sock, target, timeoutMs) -> {
            if (target.port == blackholePort) {
                // Simulate a blackholed SYN: stays pending until closed or 8 s.
                blackholeAttempts.incrementAndGet();
                long end = System.currentTimeMillis() + 8000;
                while (System.currentTimeMillis() < end) {
                    if (sock.isClosed()) {
                        throw new IOException("closed after hedge win");
                    }
                    try {
                        Thread.sleep(5);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        throw new IOException("interrupted");
                    }
                }
                throw new SocketTimeoutException("simulated timeout");
            }
            sock.setTcpNoDelay(true);
            sock.setKeepAlive(true);
            sock.connect(new InetSocketAddress(target.ip, target.port), timeoutMs);
        });
        relay.start();
        started.add(relay);

        RelayService.Snapshot primed = waitFor(relay, 4000, s -> s.targetsTested == 2);
        assertEquals(2, primed.targetsTested);
        // Pretend the blackholed target was previously the fastest so it is picked first.
        relay.getPool().markOk(pool.targets().get(0), 0.0);

        String message = "hedged-fast";
        long start = System.nanoTime();
        try (Socket client = new Socket("127.0.0.1", relay.getLocalPort())) {
            client.setSoTimeout(6000);
            client.getOutputStream().write(message.getBytes("ISO-8859-1"));
            client.getOutputStream().flush();
            assertEquals(message,
                    new String(readFully(client.getInputStream(), message.length(), 6000), "ISO-8859-1"));
        }
        long elapsedMs = (System.nanoTime() - start) / 1_000_000L;
        assertTrue("hedged connect took " + elapsedMs + " ms (should not wait for CONNECT_TIMEOUT)",
                elapsedMs < 2000);
        assertTrue("blackholed target should have been attempted", blackholeAttempts.get() >= 1);

        RelayService.Snapshot snap = waitFor(relay, 3000, s -> s.connections == 1 && s.active == 0
                && s.bytesUp == message.length() && s.bytesDown == message.length());
        assertEquals(0, snap.failedConns);
        assertTrue("expected at least one hedged failover, got " + snap.failovers, snap.failovers >= 1);
        assertEquals("online", snap.rows.get(1).status);
        // The cancelled (slower) attempt is not treated as a failed target.
        assertEquals("online", snap.rows.get(0).status);
    }

    @Test
    public void dropsFailoverTargetsWhenAllUnreachable() throws Exception {
        int dead1 = freePort();
        int dead2 = freePort();
        Config cfg = baseConfig(dead1, "off");
        cfg.TARGET_IPS = new ArrayList<>(Arrays.asList("127.0.0.1:" + dead1, "127.0.0.1:" + dead2));
        cfg.CONNECT_RETRIES = 2;
        cfg.CONNECT_TIMEOUT = 0.4;
        cfg.normalize();
        RelayService relay = startRelay(cfg);
        started.add(relay);

        try (Socket client = new Socket("127.0.0.1", relay.getLocalPort())) {
            client.setSoTimeout(4000);
            // Nothing is echoed; the relay closes the client after both targets fail.
            int b = client.getInputStream().read();
            assertEquals(-1, b);
        }
        RelayService.Snapshot snap = waitFor(relay, 3000, s -> s.failedConns == 1 && s.active == 0);
        assertEquals(1, snap.failedConns);
        for (TargetPool.Row row : snap.rows) {
            assertTrue(row.status.startsWith("cool") || row.status.equals("offline"));
        }
    }

    @Test
    public void shardMethodFragmentsClientHelloAndPreservesBytes() throws Exception {
        byte[] hello = TestFixtures.clientHelloWithSni("www.google.com");
        int shardChunks = runSharded(hello, "shard");
        int shardMaxChunks = runSharded(hello, "shard-max");
        assertTrue("shard should split the hello, got " + shardChunks, shardChunks > 10);
        assertTrue("shard-max should produce more fragments than shard ("
                + shardMaxChunks + " vs " + shardChunks + ")", shardMaxChunks > shardChunks);
    }

    private int runSharded(byte[] hello, String method) throws Exception {
        EchoServer echo = echoServer();
        Config cfg = baseConfig(echo.port(), method);
        RelayService relay = startRelay(cfg);
        started.add(relay);
        byte[] got;
        try (Socket client = new Socket("127.0.0.1", relay.getLocalPort())) {
            client.setSoTimeout(8000);
            client.setTcpNoDelay(true);
            OutputStream out = client.getOutputStream();
            out.write(hello);
            out.flush();
            got = readFully(client.getInputStream(), hello.length, 8000);
        }
        assertArrayEquals("relayed bytes must be identical to the ClientHello", hello, got);
        RelayService.Snapshot snap = waitFor(relay, 4000, s -> s.connections == 1 && s.active == 0
                && s.bytesUp == hello.length && s.bytesDown == hello.length && s.shardedConns == 1);
        assertEquals(1, snap.shardedConns);
        assertEquals(hello.length, snap.bytesUp);
        assertEquals(hello.length, snap.bytesDown);
        assertTrue("chunk counter must be positive", snap.shardChunks > 10);
        assertEquals(0, snap.failedConns);
        relay.stop();
        started.remove(relay);
        return (int) snap.shardChunks;
    }

    @Test
    public void nonTlsInitialDataPassesThroughInShardMode() throws Exception {
        EchoServer echo = echoServer();
        Config cfg = baseConfig(echo.port(), "shard");
        RelayService relay = startRelay(cfg);
        started.add(relay);
        String line = "GET / HTTP/1.0\r\n\r\n";
        // A plain payload is not a ClientHello; the relay must pass it through untouched.
        try (Socket client = new Socket("127.0.0.1", relay.getLocalPort())) {
            client.setSoTimeout(5000);
            client.getOutputStream().write(line.getBytes("ISO-8859-1"));
            client.getOutputStream().flush();
            assertEquals(line, new String(readFully(client.getInputStream(), line.length(), 5000), "ISO-8859-1"));
        }
        RelayService.Snapshot snap = waitFor(relay, 4000, s -> s.connections == 1 && s.active == 0
                && s.bytesUp == line.length() && s.bytesDown == line.length());
        assertEquals(0, snap.shardedConns);
        assertEquals(0, snap.shardChunks);
    }

    @Test
    public void stopClosesListenerAndRefusesNewConnections() throws Exception {
        EchoServer echo = echoServer();
        Config cfg = baseConfig(echo.port(), "off");
        RelayService relay = startRelay(cfg);
        int port = relay.getLocalPort();
        assertTrue(relay.isRunning());
        relay.stop();
        assertFalse(relay.isRunning());
        assertEquals(-1, relay.getLocalPort());
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress("127.0.0.1", port), 800);
            fail("listener should be closed after stop");
        } catch (IOException expected) {
            // expected
        }
        // stopping twice is harmless
        relay.stop();
        assertFalse(relay.isRunning());
    }

    private static int freePort() throws IOException {
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return s.getLocalPort();
        }
    }

    private static byte[] readFully(InputStream in, int length, long timeoutMs) throws IOException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        while (out.size() < length) {
            long remaining = deadline - System.currentTimeMillis();
            if (remaining <= 0) {
                throw new SocketTimeoutException("timed out waiting for " + length + " bytes, got " + out.size());
            }
            int n = in.read(buf, 0, Math.min(buf.length, length - out.size()));
            if (n < 0) {
                break;
            }
            out.write(buf, 0, n);
        }
        byte[] data = out.toByteArray();
        if (data.length != length) {
            throw new IOException("stream ended after " + data.length + "/" + length + " bytes");
        }
        return data;
    }

    private interface SnapshotCondition {
        boolean test(RelayService.Snapshot snapshot);
    }

    private static RelayService.Snapshot waitFor(RelayService relay, long timeoutMs, SnapshotCondition condition)
            throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        RelayService.Snapshot snap = relay.snapshot();
        while (!condition.test(snap) && System.currentTimeMillis() < deadline) {
            Thread.sleep(15);
            snap = relay.snapshot();
        }
        return snap;
    }

    /** Minimal loopback echo server used as an upstream target. */
    static final class EchoServer implements AutoCloseable {
        private final ServerSocket server;
        private final Thread thread;
        private final List<Socket> clients = Collections.synchronizedList(new ArrayList<Socket>());
        private volatile int accepted = 0;
        private volatile boolean closed = false;

        EchoServer() throws IOException {
            server = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            server.setSoTimeout(200);
            thread = new Thread(this::acceptLoop, "test-echo-accept");
            thread.setDaemon(true);
            thread.start();
        }

        int port() {
            return server.getLocalPort();
        }

        boolean awaitAccepted(int count, long timeoutMs) throws InterruptedException {
            long deadline = System.currentTimeMillis() + timeoutMs;
            while (accepted < count && System.currentTimeMillis() < deadline) {
                Thread.sleep(10);
            }
            return accepted >= count;
        }

        private void acceptLoop() {
            while (!closed) {
                Socket s;
                try {
                    s = server.accept();
                } catch (SocketTimeoutException e) {
                    continue;
                } catch (IOException e) {
                    break;
                }
                accepted++;
                clients.add(s);
                Thread worker = new Thread(() -> serve(s), "test-echo-client");
                worker.setDaemon(true);
                worker.start();
            }
        }

        private void serve(Socket s) {
            try {
                s.setTcpNoDelay(true);
                s.setSoTimeout(30000);
                InputStream in = s.getInputStream();
                OutputStream out = s.getOutputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    out.write(buf, 0, n);
                    out.flush();
                }
            } catch (IOException ignored) {
                // client gone
            } finally {
                try {
                    s.close();
                } catch (IOException ignored) {
                    // ignore
                }
                clients.remove(s);
            }
        }

        @Override
        public void close() {
            closed = true;
            try {
                server.close();
            } catch (IOException ignored) {
                // ignore
            }
            synchronized (clients) {
                for (Socket s : clients) {
                    try {
                        s.close();
                    } catch (IOException ignored) {
                        // ignore
                    }
                }
                clients.clear();
            }
        }
    }
}
