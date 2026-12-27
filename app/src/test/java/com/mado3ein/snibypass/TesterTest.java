package com.mado3ein.snibypass;

import org.junit.AfterClass;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class TesterTest {

    private static final String STORE_PASS = "changeit";
    private static File keystore;
    private static LocalTlsServer server;

    @BeforeClass
    public static void startTlsServer() throws Exception {
        File dir = Files.createTempDirectory("sbshard-tester-test").toFile();
        dir.deleteOnExit();
        keystore = new File(dir, "server.p12");
        keystore.deleteOnExit();
        generateKeystore(keystore);
        server = new LocalTlsServer(keystore);
        server.start();
    }

    @AfterClass
    public static void stopTlsServer() {
        if (server != null) {
            server.close();
        }
        if (keystore != null) {
            //noinspection ResultOfMethodCallIgnored
            keystore.delete();
            File parent = keystore.getParentFile();
            if (parent != null) {
                //noinspection ResultOfMethodCallIgnored
                parent.delete();
            }
        }
    }

    private static SSLContext clientContext;

    /**
     * Test-only TLS client context that trusts the self-signed loopback test
     * server. Production Tester always uses the platform trust store.
     */
    private static SSLContext testClientContext() throws Exception {
        if (clientContext == null) {
            TrustManager[] trustAll = new TrustManager[]{new X509TrustManager() {
                @Override
                public void checkClientTrusted(X509Certificate[] chain, String authType) {
                }

                @Override
                public void checkServerTrusted(X509Certificate[] chain, String authType) {
                }

                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }};
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trustAll, new SecureRandom());
            clientContext = ctx;
        }
        return clientContext;
    }

    private static Tester.TestResult runTest(String method, String domain, String ip, int port,
                                             double timeoutSec, String path) {
        try {
            return Tester.testMethod(new Config(), method, domain, ip, port, timeoutSec, path,
                    testClientContext());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String logDump() {
        StringBuilder sb = new StringBuilder("logs:");
        for (LogBus.Entry e : LogBus.snapshot()) {
            sb.append("\n  [").append(e.level).append("] ").append(e.message);
        }
        return sb.toString();
    }

    @Before
    public void resetLog() {
        LogBus.clear();
        LogBus.setMinLevel("debug");
    }

    private static void generateKeystore(File target) throws Exception {
        Path javaHome = Paths.get(System.getProperty("java.home"));
        File keytool = javaHome.resolve("bin").resolve("keytool.exe").toFile();
        if (!keytool.isFile()) {
            keytool = javaHome.resolve("bin").resolve("keytool").toFile();
        }
        List<String> cmd = new ArrayList<>();
        cmd.add(keytool.isFile() ? keytool.getAbsolutePath() : "keytool");
        Collections.addAll(cmd,
                "-genkeypair",
                "-alias", "localhost",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-validity", "30",
                "-dname", "CN=localhost",
                "-storetype", "PKCS12",
                "-keystore", target.getAbsolutePath(),
                "-storepass", STORE_PASS,
                "-keypass", STORE_PASS,
                "-noprompt");
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = p.getInputStream()) {
            byte[] buf = new byte[1024];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
        }
        int code = p.waitFor();
        if (code != 0) {
            throw new IllegalStateException("keytool failed (" + code + "): " + out.toString("UTF-8"));
        }
    }

    // NOTE: JSSE never sends SNI for single-label hosts such as "localhost"
    // (RFC 6066 host_name), so the tests use a dotted test domain; the TCP
    // target stays the loopback test server.
    private static final String TEST_DOMAIN = "relay.test";

    @Test
    public void shardMethodPassesRealTlsHandshake() {
        Tester.TestResult result = runTest("shard", TEST_DOMAIN, "127.0.0.1", server.port(), 10.0, "/");
        assertTrue("shard failed: " + result.error + " / " + result.httpStatus, result.ok);
        assertEquals("HTTP/1.1 200 OK", result.httpStatus);
        assertEquals("shard", result.method);
        assertEquals(TEST_DOMAIN, result.domain);
        assertEquals("127.0.0.1:" + server.port(), result.target);
        assertNotNull(result.latencyMs);
        assertTrue(result.latencyMs >= 0);
        assertTrue("expected fragmented hello, shards=" + result.shards + "\n" + logDump(), result.shards > 5);
        String line = result.line();
        assertTrue(line.startsWith("PASS"));
        assertTrue(line.contains("shard"));
    }

    @Test
    public void shardMaxAndOffAlsoCompleteRealTlsHandshake() {
        Tester.TestResult max = runTest("shard-max", TEST_DOMAIN, "127.0.0.1", server.port(), 10.0, "/");
        assertTrue("shard-max failed: " + max.error, max.ok);
        assertEquals("HTTP/1.1 200 OK", max.httpStatus);
        assertTrue("shard-max should use many tiny fragments, got " + max.shards + "\n" + logDump(), max.shards > 20);

        Tester.TestResult off = runTest("off", TEST_DOMAIN, "127.0.0.1", server.port(), 10.0, "/");
        assertTrue("off failed: " + off.error, off.ok);
        assertEquals("HTTP/1.1 200 OK", off.httpStatus);
        assertEquals(0, off.shards);
    }

    @Test
    public void customPathIsRequestedThroughRelay() {
        Tester.TestResult result = runTest("shard", TEST_DOMAIN, "127.0.0.1", server.port(), 10.0, "/sni-check?x=1");
        assertTrue("request failed: " + result.error, result.ok);
        assertTrue("sharded relay expected, got " + result.shards, result.shards > 5);
        assertEquals("HTTP/1.1 200 OK", result.httpStatus);
        assertEquals("/sni-check?x=1", server.lastPath());
    }

    @Test
    public void unknownMethodAndDeadTargetFailCleanly() throws Exception {
        Tester.TestResult unknown = runTest("mask", "localhost", "127.0.0.1", server.port(), 2.0, "/");
        assertFalse(unknown.ok);
        assertTrue(unknown.error.contains("unknown method"));
        assertTrue(unknown.line().startsWith("FAIL"));

        int deadPort;
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            deadPort = s.getLocalPort();
        }
        Tester.TestResult dead = runTest("off", "localhost", "127.0.0.1", deadPort, 2.0, "/");
        assertFalse(dead.ok);
        assertFalse(dead.error.isEmpty());
    }

    @Test
    public void resolveReturnsLoopbackForLocalhost() {
        Tester.ResolveResult resolved = Tester.resolve("localhost", 0.5);
        assertNotNull("resolve returned no ip: " + resolved.note, resolved.ip);
        assertTrue("resolve should return a valid IPv4 for localhost: " + resolved.ip,
                Config.parseIpv4(resolved.ip) != null);
        assertNotNull(resolved.note);
        assertFalse(resolved.note.isEmpty());
    }

    /**
     * Tiny TLS server with a self-signed cert. It performs a real handshake and
     * answers one HTTP request per connection.
     */
    static final class LocalTlsServer implements AutoCloseable {
        private final SSLServerSocket server;
        private final Thread acceptThread;
        private volatile boolean closed = false;
        private volatile String lastPath = "";

        LocalTlsServer(File pkcs12) throws Exception {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (FileInputStream in = new FileInputStream(pkcs12)) {
                ks.load(in, STORE_PASS.toCharArray());
            }
            KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            kmf.init(ks, STORE_PASS.toCharArray());
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(kmf.getKeyManagers(), null, null);
            server = (SSLServerSocket) ctx.getServerSocketFactory()
                    .createServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            server.setSoTimeout(250);
            acceptThread = new Thread(this::acceptLoop, "test-tls-accept");
            acceptThread.setDaemon(true);
        }

        int port() {
            return server.getLocalPort();
        }

        String lastPath() {
            return lastPath;
        }

        void start() {
            acceptThread.start();
        }

        private void acceptLoop() {
            while (!closed) {
                final SSLSocket socket;
                try {
                    socket = (SSLSocket) server.accept();
                } catch (SocketTimeoutException e) {
                    continue;
                } catch (IOException e) {
                    break;
                }
                Thread worker = new Thread(() -> serve(socket), "test-tls-client");
                worker.setDaemon(true);
                worker.start();
            }
        }

        private void serve(SSLSocket socket) {
            try (SSLSocket s = socket) {
                s.setSoTimeout(8000);
                s.startHandshake();
                InputStream in = s.getInputStream();
                ByteArrayOutputStream head = new ByteArrayOutputStream();
                int b;
                while ((b = in.read()) >= 0) {
                    head.write(b);
                    byte[] bytes = head.toByteArray();
                    int n = bytes.length;
                    if (n >= 4 && bytes[n - 4] == '\r' && bytes[n - 3] == '\n'
                            && bytes[n - 2] == '\r' && bytes[n - 1] == '\n') {
                        break;
                    }
                    if (n > 16384) {
                        break;
                    }
                }
                String request = new String(head.toByteArray(), StandardCharsets.ISO_8859_1);
                int firstEol = request.indexOf("\r\n");
                String requestLine = firstEol >= 0 ? request.substring(0, firstEol) : request;
                String[] parts = requestLine.split(" ");
                if (parts.length >= 2) {
                    lastPath = parts[1];
                }
                String body = "SNiBypass-Test-OK";
                String response = "HTTP/1.1 200 OK\r\n"
                        + "Content-Type: text/plain\r\n"
                        + "Content-Length: " + body.length() + "\r\n"
                        + "Connection: close\r\n\r\n" + body;
                OutputStream out = s.getOutputStream();
                out.write(response.getBytes(StandardCharsets.US_ASCII));
                out.flush();
            } catch (IOException ignored) {
                // handshake or read failed: the client test asserts on its own result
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
        }
    }
}
