package com.mado3ein.snibypass;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Reader;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** Supervises the app's loopback-only usque process. A live listener alone is not READY. */
public final class WarpEngine {
    public static final int WARP_PORT = 40445;
    private static final String LOOPBACK = "127.0.0.1";
    private static final String PROBE_IP = "1.1.1.1";
    private static final int REGISTER_TIMEOUT_MS = 45_000;
    private static final int STARTUP_TIMEOUT_MS = 25_000;
    private static final int HEALTH_INTERVAL_MS = 30_000;
    private static final int MAX_BACKOFF_MS = 60_000;
    private static final int MAX_CONFIG_CHARS = 32_768;

    enum Transport { QUIC, HTTP2 }

    private static final List<String> WARP_DOMAINS = Arrays.asList(
            "instagram.com", "cdninstagram.com", "facebook.com", "fbcdn.net", "meta.com",
            "gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com",
            "chatgpt.com", "openai.com", "claude.ai", "telegram.org", "t.me", "whatsapp.com",
            "whatsapp.net", "x.com", "twitter.com", "twimg.com");

    private static final Object LOCK = new Object();
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "sb-warp-supervisor");
        t.setDaemon(true);
        return t;
    });
    // All mutable session state is guarded by LOCK. WORKER serializes process ownership,
    // including cleanup of the old session before a replacement can bind the port.
    private static Session current;

    private WarpEngine() {}

    public static boolean shouldRouteViaWarp(String host) {
        if (host == null) return false;
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        Long ip = Config.parseIpv4(h);
        if (ip != null) {
            long prefix16 = ip >>> 16;
            return prefix16 == ((149 << 8) | 154) || prefix16 == ((91 << 8) | 108);
        }
        for (String d : WARP_DOMAINS) {
            if (h.equals(d) || h.endsWith("." + d)) return true;
        }
        return false;
    }

    public static boolean isActive() {
        synchronized (LOCK) {
            return current != null && alive(current.process);
        }
    }

    public static int activePort() {
        synchronized (LOCK) {
            return current != null && current.ready && alive(current.process) ? WARP_PORT : -1;
        }
    }

    static Proxy dnsProxy(int port) {
        return new Proxy(Proxy.Type.SOCKS, new InetSocketAddress(LOOPBACK, port));
    }

    public static boolean start(String nativeLibDir, File filesDir) {
        synchronized (LOCK) {
            stopLocked();
            if (nativeLibDir == null || nativeLibDir.trim().isEmpty()) return false;
            File bin = new File(nativeLibDir, "libwarp.so");
            if (!bin.isFile()) {
                LogBus.warn("[WARP] libwarp.so not found");
                return false;
            }
            File dir = new File(filesDir, "warp_cache");
            if (!dir.isDirectory() && !dir.mkdirs()) {
                LogBus.error("[WARP] Cannot create private config directory");
                return false;
            }
            Session session = new Session(bin, dir);
            current = session;
            session.task = WORKER.submit(session::run);
            return true;
        }
    }

    public static void stop() {
        synchronized (LOCK) {
            stopLocked();
        }
    }

    private static void stopLocked() {
        Session old = current;
        current = null;
        if (old == null) return;
        closeQuietly(old.probeSocket);
        if (old.process != null) old.process.destroy();
        old.task.cancel(true);
    }

    static List<String> proxyCommand(File bin, File config, Transport transport) {
        List<String> cmd = new ArrayList<>(Arrays.asList(bin.getAbsolutePath(), "--config",
                config.getAbsolutePath(), transport == Transport.QUIC ? "l4-socks" : "socks",
                "--bind", LOOPBACK, "--port", String.valueOf(WARP_PORT),
                "--connect-port", "443", "--local-dns=false", "--system-dns=false"));
        if (transport == Transport.HTTP2) cmd.add("--http2");
        return cmd;
    }

    static boolean validConfig(File file) throws IOException {
        if (!file.isFile() || file.length() == 0 || file.length() > MAX_CONFIG_CHARS) return false;
        try (Reader reader = new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8)) {
            StringBuilder json = new StringBuilder();
            char[] buf = new char[1024];
            for (int n; (n = reader.read(buf)) != -1; ) {
                json.append(buf, 0, n);
                if (json.length() > MAX_CONFIG_CHARS) return false;
            }
            JSONObject obj = new JSONObject(json.toString());
            for (String field : Arrays.asList("private_key", "endpoint_pub_key", "id", "access_token", "ipv6")) {
                Object value = obj.opt(field);
                if (!(value instanceof String) || ((String) value).trim().isEmpty()) return false;
            }
            return Config.parseIpv4(obj.optString("endpoint_v4")) != null
                    && Config.parseIpv4(obj.optString("ipv4")) != null;
        } catch (JSONException e) {
            return false;
        }
    }

    private static final class Session {
        final File bin;
        final File dir;
        final File config;
        Future<?> task;
        Process process;
        Socket probeSocket;
        boolean ready;

        Session(File bin, File dir) {
            this.bin = bin;
            this.dir = dir;
            this.config = new File(dir, "usque_config.json");
        }

        void run() {
            try {
                if (!prepareConfig()) return;
                Transport mode = Transport.QUIC;
                int backoffMs = 1000;
                while (true) {
                    checkCurrent();
                    LogBus.info("[WARP] Connecting via " + mode);
                    Process proxy = spawn(proxyCommand(bin, config, mode));
                    Output output = new Output(proxy, false);
                    try {
                        awaitReady(proxy);
                        publishReady(true);
                        LogBus.ok("[WARP] READY via " + mode + " on " + LOOPBACK + ":" + WARP_PORT);
                        backoffMs = 1000;
                        monitor(proxy);
                    } catch (IOException e) {
                        checkCurrent();
                        LogBus.warn("[WARP] " + mode + ": " + e.getMessage());
                    } finally {
                        finish(proxy);
                    }
                    output.thread.join(500);
                    if (output.cliError || output.configError) {
                        LogBus.error("[WARP] CLI/config mismatch; automatic retries stopped");
                        return;
                    }
                    sleepWithJitter(backoffMs);
                    backoffMs = Math.min(MAX_BACKOFF_MS, backoffMs * 2);
                    mode = mode == Transport.QUIC ? Transport.HTTP2 : Transport.QUIC;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (IOException e) {
                synchronized (LOCK) {
                    if (current == this) LogBus.error("[WARP] " + e.getMessage());
                }
            } finally {
                synchronized (LOCK) {
                    if (current == this) current = null;
                }
            }
        }

        boolean prepareConfig() throws IOException, InterruptedException {
            if (config.exists()) {
                if (validConfig(config)) return true;
                throw new IOException("Invalid usque_config.json; existing account file was not overwritten");
            }
            for (int attempt = 1; attempt <= 3; attempt++) {
                checkCurrent();
                if (register()) return true;
                if (attempt < 3) sleepWithJitter(2000 * attempt);
            }
            throw new IOException("Registration did not produce a usable config after 3 attempts");
        }

        boolean register() throws IOException, InterruptedException {
            File tmp = File.createTempFile("usque-register-", ".json", dir);
            // usque prompts before overwriting a loaded config. Give it a fresh path.
            if (!tmp.delete()) throw new IOException("Cannot prepare temporary account path");
            try {
                LogBus.info("[WARP] Registering MASQUE account");
                Process reg = spawn(Arrays.asList(bin.getAbsolutePath(), "--config", tmp.getAbsolutePath(),
                        "register", "--accept-tos"));
                Output output = new Output(reg, true);
                try {
                    if (!waitForExit(reg, REGISTER_TIMEOUT_MS)) {
                        LogBus.warn("[WARP] Registration timed out (child output: " + output.registrationHint + ")");
                        return false;
                    }
                    output.thread.join(500);
                    if (output.cliError) throw new IOException("Registration CLI does not match bundled usque");
                    int exitCode = reg.exitValue();
                    if (exitCode != 0) {
                        LogBus.warn("[WARP] Registration process exited with code " + exitCode
                                + " (child output: " + output.registrationHint + ")");
                        return false;
                    }
                    if (!validConfig(tmp)) {
                        LogBus.warn(tmp.isFile() && tmp.length() > 0
                                ? "[WARP] Registration exited successfully but the generated config was rejected"
                                : "[WARP] Registration exited successfully but did not write a non-empty config");
                        return false;
                    }
                    synchronized (LOCK) {
                        checkCurrent();
                        if (!tmp.renameTo(config)) throw new IOException("Cannot install usque config");
                    }
                    LogBus.ok("[WARP] MASQUE account registered");
                    return true;
                } finally {
                    finish(reg);
                }
            } finally {
                tmp.delete();
            }
        }

        Process spawn(List<String> cmd) throws IOException, InterruptedException {
            synchronized (LOCK) {
                checkCurrent();
                ProcessBuilder pb = new ProcessBuilder(cmd).directory(dir).redirectErrorStream(true);
                pb.environment().put("HOME", dir.getAbsolutePath());
                pb.environment().put("XDG_CACHE_HOME", dir.getAbsolutePath());
                pb.environment().put("TMPDIR", dir.getAbsolutePath());
                Process p = pb.start();
                process = p;
                closeQuietly(p.getOutputStream());
                return p;
            }
        }

        void finish(Process p) {
            synchronized (LOCK) {
                ready = false;
                if (alive(p)) p.destroy();
                if (process == p) process = null;
            }
            // Give the subprocess a bounded time to release loopback before the next launch.
            boolean interrupted = Thread.interrupted();
            try {
                waitForExit(p, 1000);
            } catch (InterruptedException e) {
                interrupted = true;
            } finally {
                if (interrupted) Thread.currentThread().interrupt();
            }
        }

        void awaitReady(Process p) throws IOException, InterruptedException {
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(STARTUP_TIMEOUT_MS);
            IOException last = null;
            for (long remaining; (remaining = deadline - System.nanoTime()) > 0; ) {
                checkCurrent();
                requireAlive(p);
                try {
                    probe((int) Math.max(1, Math.min(16_000, TimeUnit.NANOSECONDS.toMillis(remaining))));
                    requireAlive(p);
                    return;
                } catch (IOException e) {
                    last = e;
                    Thread.sleep(350);
                }
            }
            throw new IOException("startup probe failed" + (last == null ? "" : ": " + last), last);
        }

        void monitor(Process p) throws IOException, InterruptedException {
            int failures = 0;
            while (true) {
                if (waitForExit(p, failures == 0 ? HEALTH_INTERVAL_MS : 2000)) requireAlive(p);
                checkCurrent();
                try {
                    probe(10_000);
                    requireAlive(p);
                    if (failures != 0) LogBus.ok("[WARP] Health probe recovered");
                    failures = 0;
                    publishReady(true);
                } catch (IOException e) {
                    publishReady(false);
                    if (++failures >= 2) throw new IOException("health probe failed: " + e, e);
                    LogBus.warn("[WARP] Health probe failed; checking again");
                }
            }
        }

        void probe(int timeoutMs) throws IOException, InterruptedException {
            try (Socket tcp = new Socket()) {
                synchronized (LOCK) {
                    checkCurrent();
                    probeSocket = tcp;
                }
                try {
                    Socks5.connectViaSocks5(tcp, LOOPBACK, WARP_PORT, PROBE_IP, 443,
                            Math.min(timeoutMs, 500), timeoutMs);
                    SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                    // IP literal avoids DNS. Certificate chain and IP SAN must both verify.
                    try (SSLSocket tls = (SSLSocket) factory.createSocket(tcp, PROBE_IP, 443, true)) {
                        SSLParameters params = tls.getSSLParameters();
                        params.setEndpointIdentificationAlgorithm("HTTPS");
                        tls.setSSLParameters(params);
                        tls.setSoTimeout(Math.min(timeoutMs, 4000));
                        try {
                            tls.startHandshake();
                        } catch (SocketTimeoutException e) {
                            SocketTimeoutException tagged = new SocketTimeoutException(
                                    "TLS handshake through WARP timed out");
                            tagged.initCause(e);
                            throw tagged;
                        }
                    }
                } finally {
                    synchronized (LOCK) {
                        probeSocket = null;
                    }
                }
            }
        }

        void publishReady(boolean healthy) throws InterruptedException {
            synchronized (LOCK) {
                checkCurrent();
                ready = healthy;
            }
        }

        void checkCurrent() throws InterruptedException {
            synchronized (LOCK) {
                if (current != this || Thread.currentThread().isInterrupted()) throw new InterruptedException();
            }
        }
    }

    private static final class Output {
        final Thread thread;
        volatile boolean cliError;
        volatile boolean configError;

        volatile String registrationHint = "none captured";

        Output(Process p, boolean registration) {
            thread = new Thread(() -> {
                try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(),
                        StandardCharsets.UTF_8))) {
                    for (String line; (line = r.readLine()) != null; ) {
                        String message = line.toLowerCase(Locale.ROOT);
                        if (message.contains("unknown flag") || message.contains("unknown shorthand flag")
                                || message.contains("unknown command")) cliError = true;
                        if (message.contains("config not loaded") || message.contains("failed to get private key")
                                || message.contains("failed to get public key")) configError = true;
                        if (line.trim().isEmpty()) continue;
                        if (registration) {
                            // Registration output may contain credentials; keep only fixed labels.
                            if (message.contains("no such host") || message.contains("temporary failure in name resolution")) {
                                registrationHint = "DNS resolution error";
                            } else if (message.contains("certificate") || message.contains("tls handshake")) {
                                registrationHint = "TLS or certificate error";
                            } else if (message.contains("timeout") || message.contains("deadline exceeded")) {
                                registrationHint = "timeout reported by usque";
                            } else if (message.contains("connection refused") || message.contains("network is unreachable")
                                    || message.contains("connection reset")) {
                                registrationHint = "network connection error";
                            } else if (registrationHint.equals("none captured")) {
                                registrationHint = "unclassified";
                            }
                        } else {
                            LogBus.debug("[usque] " + line.trim());
                        }
                    }
                } catch (IOException ignored) {
                    // Child was stopped or closed its output.
                }
            }, "sb-warp-output");
            thread.setDaemon(true);
            thread.start();
        }
    }

    private static boolean alive(Process p) {
        if (p == null) return false;
        try {
            p.exitValue();
            return false;
        } catch (IllegalThreadStateException e) {
            return true;
        }
    }

    private static void requireAlive(Process p) throws IOException {
        if (!alive(p)) throw new IOException("usque exited (code=" + p.exitValue() + ")");
    }

    // Process.waitFor(timeout) is not available on all supported Android versions.
    private static boolean waitForExit(Process p, int timeoutMs) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        for (long remaining; alive(p) && (remaining = deadline - System.nanoTime()) > 0; ) {
            Thread.sleep(Math.max(1, Math.min(200, TimeUnit.NANOSECONDS.toMillis(remaining))));
        }
        return !alive(p);
    }

    private static void sleepWithJitter(int delayMs) throws InterruptedException {
        Thread.sleep(Math.min(MAX_BACKOFF_MS, delayMs + ThreadLocalRandom.current().nextInt(delayMs / 4 + 1)));
    }

    private static void closeQuietly(java.io.Closeable c) {
        if (c == null) return;
        try {
            c.close();
        } catch (IOException ignored) {
        }
    }
}
