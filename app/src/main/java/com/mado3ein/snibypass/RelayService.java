package com.mado3ein.snibypass;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.IntSupplier;

/**
 * Dual-mode local TCP relay:
 * 1) VPN Direct Mode (SOCKS5 from hev-socks5-tunnel -> DoH -> ciadpi / TLS Record Split + 4-stage DPI Diag)
 * 2) Classic Relay Mode (127.0.0.1:40443 -> Hedged Failover TARGET_IPS + ClientHello Sharding)
 */
public final class RelayService {

    public static final class Snapshot {
        public boolean running;
        public String method = "shard";
        public String listen = "";
        public double uptime;
        public long connections;
        public long active;
        public long failedConns;
        public long failovers;
        public long bytesUp;
        public long bytesDown;
        public long shardedConns;
        public long shardChunks;
        public int targetsTotal;
        public int targetsHealthy;
        public int targetsTested;
        public List<TargetPool.Row> rows = new ArrayList<>();
    }

    private static final int BUFFER_SIZE = 65536;
    static final long HEDGE_DELAY_MS = 250L;

    interface Connector {
        void connect(Socket sock, TargetPool.Target target, int timeoutMs) throws IOException;
    }

    interface DomainResolver {
        String resolve(String host, double timeoutSec, int warpPort);
    }

    private static final Connector DEFAULT_CONNECTOR = (sock, target, timeoutMs) -> {
        sock.setTcpNoDelay(true);
        sock.setKeepAlive(true);
        sock.connect(new InetSocketAddress(target.ip, target.port), timeoutMs);
    };

    private static final class ConnectResult {
        final TargetPool.Target target;
        final Socket socket;
        final double latencyMs;
        final String error;
        final boolean lost;

        private ConnectResult(TargetPool.Target target, Socket socket, double latencyMs,
                              String error, boolean lost) {
            this.target = target;
            this.socket = socket;
            this.latencyMs = latencyMs;
            this.error = error;
            this.lost = lost;
        }

        static ConnectResult ok(TargetPool.Target target, Socket socket, double latencyMs) {
            return new ConnectResult(target, socket, latencyMs, null, false);
        }

        static ConnectResult failed(TargetPool.Target target, String error) {
            return new ConnectResult(target, null, 0.0, error, false);
        }

        static ConnectResult lost(TargetPool.Target target) {
            return new ConnectResult(target, null, 0.0, null, true);
        }
    }

    private static final class ConnectOutcome {
        final TargetPool.Target target;
        final Socket socket;
        final double latencyMs;
        final int started;

        ConnectOutcome(TargetPool.Target target, Socket socket, double latencyMs, int started) {
            this.target = target;
            this.socket = socket;
            this.latencyMs = latencyMs;
            this.started = started;
        }
    }

    private final Config cfg;
    private final TargetPool pool;
    private final DomainResolver resolver;
    private final IntSupplier readyWarpPort;
    private final Object statsLock = new Object();
    private final Set<Socket> sockets = ConcurrentHashMap.newKeySet();
    private volatile Connector connector = DEFAULT_CONNECTOR;

    private volatile boolean running;
    private volatile boolean stopFlag;
    private volatile ServerSocket listener;
    private volatile int localPort = -1;
    private volatile String lastError = "";
    private CountDownLatch stopLatch = new CountDownLatch(1);
    private Thread acceptThread;
    private Thread healthThread;
    private ExecutorService workers;

    private long connections;
    private long active;
    private long failedConns;
    private long failovers;
    private long bytesUp;
    private long bytesDown;
    private long shardedConns;
    private long shardChunks;
    private double startedAt;

    public RelayService(Config cfg, TargetPool pool) {
        this(cfg, pool, DpiDiag::resolveCached, WarpEngine::activePort);
    }

    RelayService(Config cfg, TargetPool pool, DomainResolver resolver, IntSupplier readyWarpPort) {
        this.cfg = cfg;
        this.pool = pool;
        this.resolver = resolver;
        this.readyWarpPort = readyWarpPort;
    }

    public boolean isRunning() {
        return running;
    }

    public int getLocalPort() {
        return localPort;
    }

    public String getLastError() {
        return lastError;
    }

    public TargetPool getPool() {
        return pool;
    }

    public Config getConfig() {
        return cfg;
    }

    void setConnector(Connector c) {
        connector = c == null ? DEFAULT_CONNECTOR : c;
    }

    // ------------------------------------------------------------------ lifecycle
    public synchronized void start() throws IOException {
        if (running) {
            return;
        }
        stopFlag = false;
        lastError = "";
        final ServerSocket server = new ServerSocket();
        try {
            server.setReuseAddress(true);
            server.bind(new InetSocketAddress(cfg.LISTEN_HOST, cfg.LISTEN_PORT), 256);
            server.setSoTimeout(400);
        } catch (IOException e) {
            closeQuietly(server);
            lastError = "cannot listen on " + cfg.LISTEN_HOST + ":" + cfg.LISTEN_PORT + " - " + e.getMessage();
            throw new IOException(lastError, e);
        }
        listener = server;
        localPort = server.getLocalPort();
        stopLatch = new CountDownLatch(1);
        synchronized (statsLock) {
            connections = 0;
            active = 0;
            failedConns = 0;
            failovers = 0;
            bytesUp = 0;
            bytesDown = 0;
            shardedConns = 0;
            shardChunks = 0;
            startedAt = System.currentTimeMillis() / 1000.0;
        }
        workers = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "sb-relay");
            t.setDaemon(true);
            return t;
        });
        running = true;
        String modeTag = cfg.VPN_DIRECT_MODE
                ? ("VPN-DIRECT | engine=" + ("shard-max".equals(cfg.METHOD) && CiaDpiEngine.isActive()
                ? "ciadpi(" + CiaDpiEngine.activeLabel() + ")" : cfg.METHOD))
                : ("CLASSIC | method=" + cfg.METHOD + " | targets=" + pool.size());
        LogBus.ok("relay listening on " + cfg.LISTEN_HOST + ":" + localPort + " | " + modeTag);
        acceptThread = new Thread(this::acceptLoop, "sb-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
        if (!cfg.VPN_DIRECT_MODE) {
            healthThread = new Thread(this::healthLoop, "sb-health");
            healthThread.setDaemon(true);
            healthThread.start();
        }
    }

    public void stop() {
        boolean wasRunning;
        synchronized (this) {
            wasRunning = running;
            running = false;
            stopFlag = true;
        }
        closeQuietly(listener);
        listener = null;
        stopLatch.countDown();
        for (Socket s : sockets) {
            closeQuietly(s);
        }
        sockets.clear();
        ExecutorService poolExec = workers;
        if (poolExec != null) {
            poolExec.shutdownNow();
        }
        joinQuietly(acceptThread, 1200);
        joinQuietly(healthThread, 1200);
        acceptThread = null;
        healthThread = null;
        workers = null;
        localPort = -1;
        if (wasRunning) {
            LogBus.info("relay stopped");
        }
    }

    private static void joinQuietly(Thread t, long ms) {
        if (t == null || t == Thread.currentThread()) {
            return;
        }
        try {
            t.join(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    // ------------------------------------------------------------------ accept
    private void acceptLoop() {
        while (!stopFlag && running) {
            ServerSocket server = listener;
            if (server == null) {
                break;
            }
            Socket client;
            try {
                client = server.accept();
            } catch (SocketTimeoutException e) {
                continue;
            } catch (IOException e) {
                break;
            }
            if (stopFlag || !running) {
                closeQuietly(client);
                break;
            }
            boolean overLimit;
            synchronized (statsLock) {
                overLimit = active >= Math.max(8, cfg.MAX_CONNECTIONS);
            }
            if (overLimit) {
                LogBus.warn("connection limit " + cfg.MAX_CONNECTIONS + " reached; dropping "
                        + client.getInetAddress().getHostAddress());
                closeQuietly(client);
                continue;
            }
            ExecutorService exec = workers;
            if (exec == null) {
                closeQuietly(client);
                break;
            }
            try {
                exec.execute(() -> handleClient(client));
            } catch (RejectedExecutionException e) {
                closeQuietly(client);
            }
        }
    }

    // ------------------------------------------------------------------ stats
    private void bump(String key, long amount) {
        synchronized (statsLock) {
            switch (key) {
                case "connections": connections += amount; break;
                case "active": active += amount; break;
                case "failed_conns": failedConns += amount; break;
                case "failovers": failovers += amount; break;
                case "bytes_up": bytesUp += amount; break;
                case "bytes_down": bytesDown += amount; break;
                case "sharded_conns": shardedConns += amount; break;
                case "shard_chunks": shardChunks += amount; break;
                default: break;
            }
        }
    }

    // ------------------------------------------------------------------ dispatch
    private void handleClient(Socket client) {
        if (cfg.VPN_DIRECT_MODE) {
            handleSocksClient(client);
            return;
        }
        Socket upstream = null;
        String peer = "?";
        try {
            peer = client.getInetAddress().getHostAddress();
            bump("connections", 1);
            int retries = Math.max(1, cfg.CONNECT_RETRIES);
            List<TargetPool.Target> targets = pool.candidates(retries);
            int attempted = targets.size();
            ConnectOutcome outcome = connectHedged(targets);
            if (outcome == null) {
                if (!stopFlag) {
                    bump("failed_conns", 1);
                    LogBus.warn("no reachable target for " + peer + " after " + attempted + " attempt(s)");
                }
                return;
            }
            upstream = outcome.socket;
            pool.markOk(outcome.target, outcome.latencyMs);
            if (outcome.started > 1) {
                bump("failovers", outcome.started - 1);
                LogBus.info("failover: " + peer + " -> " + outcome.target.key() + " (" + outcome.latencyMs
                        + " ms, attempt " + outcome.started + ")");
            } else {
                LogBus.debug("conn " + peer + " -> " + outcome.target.key() + " (" + outcome.latencyMs + " ms)");
            }
            boolean aborted = false;
            try {
                client.setTcpNoDelay(true);
                client.setKeepAlive(true);
            } catch (IOException ignored) {
                aborted = true;
            }
            if (aborted) {
                return;
            }
            sockets.add(client);
            sockets.add(upstream);
            bump("active", 1);
            try {
                relay(client, upstream);
            } finally {
                sockets.remove(client);
                sockets.remove(upstream);
                bump("active", -1);
                closeQuietly(client);
                closeQuietly(upstream);
            }
        } catch (RuntimeException e) {
            LogBus.warn("connection handler error: " + e);
        } finally {
            sockets.remove(client);
            closeQuietly(client);
            if (upstream != null) {
                sockets.remove(upstream);
                closeQuietly(upstream);
            }
        }
    }

    // ------------------------------------------------------------------ VPN Direct SOCKS5 + Diag
    private void rejectSocks(Socket client, int reply, String message) {
        bump("failed_conns", 1);
        LogBus.debug(message);
        Socks5.sendReply(client, reply);
    }

    private void handleSocksClient(Socket client) {
        Socket upstream = null;
        sockets.add(client);
        try {
            if (stopFlag) return;
            bump("connections", 1);
            client.setTcpNoDelay(true);
            client.setKeepAlive(true);
            client.setSoTimeout(5000);
            Socks5.Request req = Socks5.readRequest(client);
            client.setSoTimeout(0);
            if (req == null) {
                return;
            }

            // mapdns handles the VPN's DNS separately; never forward plain TCP DNS.
            if (req.port == 53) {
                rejectSocks(client, 0x02, "[DNS_BLOCKED] plain TCP DNS: " + req.label());
                return;
            }

            // Known domains and literal addresses are classified before any DNS query.
            boolean useWarp = WarpEngine.shouldRouteViaWarp(req.host);
            int warpPort = useWarp ? readyWarpPort.getAsInt() : -1;
            if (useWarp && warpPort <= 0) {
                rejectSocks(client, 0x04, "[WARP_UNAVAILABLE] " + req.label());
                return;
            }

            String destIp = req.isDomain ? resolver.resolve(req.host, 4.0, warpPort) : req.host;
            if (destIp == null || (req.isDomain && Config.parseIpv4(destIp) == null)
                    || DpiDiag.isLikelyPoisonedIp(destIp)) {
                rejectSocks(client, 0x04, "[DNS_BLOCKED] no usable address: " + req.label());
                return;
            }

            // An unlisted domain may still resolve to an address covered by the WARP ranges.
            if (!useWarp && WarpEngine.shouldRouteViaWarp(destIp)) {
                useWarp = true;
                warpPort = readyWarpPort.getAsInt();
                if (warpPort <= 0) {
                    rejectSocks(client, 0x04, "[WARP_UNAVAILABLE] " + req.label());
                    return;
                }
            }
            if (stopFlag) return;
            String method = cfg.METHOD.toLowerCase(Locale.US);
            int ciadpiPort = CiaDpiEngine.activePort();
            boolean useCiaDpi = !useWarp && "shard-max".equals(method) && ciadpiPort > 0;
            int timeoutMs = (int) Math.max(1500, cfg.CONNECT_TIMEOUT * 1000.0);

            // Stage 2: TCP connect (WARP, ciadpi, or direct)
            long t0 = System.nanoTime();
            try {
                if (useWarp || useCiaDpi) {
                    upstream = new Socket();
                    sockets.add(upstream);
                    if (stopFlag) return;
                    Socks5.connectViaSocks5(upstream, "127.0.0.1", useWarp ? warpPort : ciadpiPort,
                            destIp, req.port, timeoutMs, timeoutMs);
                    if (useWarp) LogBus.ok("[WARP] " + req.host + " -> 127.0.0.1:" + warpPort);
                } else {
                    upstream = new Socket();
                    sockets.add(upstream);
                    if (stopFlag) return;
                    upstream.setTcpNoDelay(true);
                    upstream.setKeepAlive(true);
                    upstream.connect(new InetSocketAddress(destIp, req.port), timeoutMs);
                }
            } catch (IOException e) {
                double ms = (System.nanoTime() - t0) / 1_000_000.0;
                DpiDiag.logConnectError(req.host + " (" + destIp + ":" + req.port + ")", e, ms);
                bump("failed_conns", 1);
                Socks5.sendReply(client, e instanceof java.net.ConnectException ? 0x05 : 0x04);
                return;
            }

            Socks5.sendReply(client, 0x00);
            bump("active", 1);
            try {
                boolean expectTls = !useWarp && (req.port == 443 || req.port == 8443);
                relayDirectWithDiag(client, upstream, req.host, destIp + ":" + req.port, expectTls, useCiaDpi);
            } finally {
                sockets.remove(client);
                sockets.remove(upstream);
                bump("active", -1);
                closeQuietly(client);
                closeQuietly(upstream);
            }
        } catch (IOException | RuntimeException e) {
            LogBus.debug("socks handler: " + e.getMessage());
        } finally {
            sockets.remove(client);
            closeQuietly(client);
            if (upstream != null) {
                sockets.remove(upstream);
                closeQuietly(upstream);
            }
        }
    }

    private void relayDirectWithDiag(Socket client, Socket upstream, String reqHost,
                                     String dest, boolean expectTls, boolean viaCiaDpi) {
        final AtomicBoolean aborted = new AtomicBoolean(false);
        final String method = cfg.METHOD.toLowerCase(Locale.US);
        final Runnable closeBoth = () -> {
            closeQuietly(client);
            closeQuietly(upstream);
        };
        ExecutorService exec = workers;
        if (exec == null) {
            return;
        }

        if (!expectTls) {
            Future<?> down = exec.submit(() -> pump(upstream, client, false, aborted, closeBoth));
            Future<?> up = exec.submit(() -> pump(client, upstream, true, aborted, closeBoth));
            await(up);
            await(down);
            return;
        }

        // Stage 3: Read ClientHello and apply selected DPI engine
        Tls.HelloInfo info = null;
        String engineTag;
        try {
            byte[] initial = readInitialClient(client);
            if (initial.length == 0) {
                return;
            }
            info = Tls.parseClientHello(initial);
            if (info != null && viaCiaDpi) {
                // Hand full ClientHello to ciadpi so it applies Fake SNI / TTL / OOB / TLSRec on the wire
                upstream.getOutputStream().write(initial);
                upstream.getOutputStream().flush();
                bump("sharded_conns", 1);
                bump("shard_chunks", 1);
                bump("bytes_up", initial.length);
                engineTag = "ciadpi:" + CiaDpiEngine.activeLabel();
            } else if (info != null && !"off".equals(method)) {
                int chunks = Shard.sendSmartSniSplit(upstream, initial, info, cfg);
                bump("sharded_conns", 1);
                bump("shard_chunks", chunks);
                bump("bytes_up", initial.length);
                engineTag = (cfg.TLS_RECORD_SPLIT ? "tlsrec+shard(" : "shard(") + chunks + ")";
            } else {
                upstream.getOutputStream().write(initial);
                upstream.getOutputStream().flush();
                bump("bytes_up", initial.length);
                engineTag = "off";
            }
        } catch (IOException e) {
            LogBus.warn("[DIAG:SEND_FAIL] " + reqHost + " -> " + e.getMessage());
            closeBoth.run();
            return;
        }

        // Stage 4: Inspect first response bytes to detect DPI RST / Blackhole / Fake-TTL Alert / ServerHello
        if (info != null) {
            byte[] firstBuf = new byte[4096];
            long tHello = System.nanoTime();
            try {
                upstream.setSoTimeout(4500);
                int n = upstream.getInputStream().read(firstBuf);
                upstream.setSoTimeout(0);
                double tlsMs = (System.nanoTime() - tHello) / 1_000_000.0;
                String sni = (info.sni != null && !info.sni.isEmpty()) ? info.sni : reqHost;
                DpiDiag.logFirstTlsResponse(sni, dest, engineTag, firstBuf, n, null, tlsMs);
                if (n <= 0) {
                    closeBoth.run();
                    return;
                }
                client.getOutputStream().write(firstBuf, 0, n);
                client.getOutputStream().flush();
                bump("bytes_down", n);
            } catch (IOException e) {
                double tlsMs = (System.nanoTime() - tHello) / 1_000_000.0;
                String sni = (info.sni != null && !info.sni.isEmpty()) ? info.sni : reqHost;
                DpiDiag.logFirstTlsResponse(sni, dest, engineTag, firstBuf, -1, e, tlsMs);
                closeBoth.run();
                return;
            }
        }

        Future<?> down = exec.submit(() -> pump(upstream, client, false, aborted, closeBoth));
        Future<?> up = exec.submit(() -> pump(client, upstream, true, aborted, closeBoth));
        await(up);
        await(down);
    }

    // ------------------------------------------------------------------ classic hedged failover
    private ConnectOutcome connectHedged(List<TargetPool.Target> targets) {
        ExecutorService exec = workers;
        if (targets == null || targets.isEmpty() || exec == null) {
            return null;
        }
        final long hedgeNs = TimeUnit.MILLISECONDS.toNanos(HEDGE_DELAY_MS);
        final AtomicBoolean claimed = new AtomicBoolean(false);
        final Set<Socket> attempts = ConcurrentHashMap.newKeySet();
        final Object attemptsLock = new Object();
        final CompletionService<ConnectResult> completion = new ExecutorCompletionService<>(exec);
        final List<Future<ConnectResult>> futures = new ArrayList<>();
        int next = 0;
        int started = 0;
        int inFlight = 0;
        long lastLaunchNs = 0L;
        ConnectOutcome outcome = null;
        try {
            while (!stopFlag) {
                long now = System.nanoTime();
                boolean launch = next < targets.size()
                        && (started == 0 || inFlight == 0 || now - lastLaunchNs >= hedgeNs);
                if (launch) {
                    TargetPool.Target target = targets.get(next++);
                    lastLaunchNs = now;
                    started++;
                    try {
                        futures.add(completion.submit(
                                () -> attemptConnect(target, claimed, attempts, attemptsLock)));
                        inFlight++;
                    } catch (RejectedExecutionException e) {
                        break;
                    }
                    continue;
                }
                if (inFlight <= 0) {
                    break;
                }
                long waitNs = next < targets.size()
                        ? Math.max(0L, hedgeNs - (System.nanoTime() - lastLaunchNs)) : -1L;
                Future<ConnectResult> done;
                try {
                    done = waitNs < 0 ? completion.take() : completion.poll(waitNs, TimeUnit.NANOSECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                if (done == null) {
                    continue;
                }
                inFlight--;
                ConnectResult r;
                try {
                    r = done.get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (ExecutionException | CancellationException e) {
                    continue;
                }
                if (r == null || r.lost) {
                    continue;
                }
                if (r.socket != null) {
                    outcome = new ConnectOutcome(r.target, r.socket, r.latencyMs, started);
                    break;
                }
                pool.markFail(r.target, Math.max(0, cfg.COOLDOWN_SECONDS));
                LogBus.warn("target " + r.target.key() + " failed: " + r.error);
            }
        } finally {
            if (outcome == null) {
                synchronized (attemptsLock) {
                    claimed.set(true);
                }
            }
            for (Future<ConnectResult> f : futures) {
                f.cancel(true);
            }
            for (Socket s : new ArrayList<>(attempts)) {
                if (outcome != null && s == outcome.socket) {
                    continue;
                }
                attempts.remove(s);
                sockets.remove(s);
                closeQuietly(s);
            }
        }
        return outcome;
    }

    private ConnectResult attemptConnect(TargetPool.Target target, AtomicBoolean claimed,
                                         Set<Socket> attempts, Object attemptsLock) {
        Socket sock = new Socket();
        synchronized (attemptsLock) {
            if (claimed.get()) {
                closeQuietly(sock);
                return ConnectResult.lost(target);
            }
            attempts.add(sock);
            sockets.add(sock);
        }
        long t0 = System.nanoTime();
        try {
            int timeoutMs = (int) Math.max(1, cfg.CONNECT_TIMEOUT * 1000.0);
            connector.connect(sock, target, timeoutMs);
            double latency = Math.round(((System.nanoTime() - t0) / 1_000_000.0) * 10.0) / 10.0;
            if (claimed.compareAndSet(false, true)) {
                attempts.remove(sock);
                return ConnectResult.ok(target, sock, latency);
            }
            discardAttempt(sock, attempts);
            return ConnectResult.lost(target);
        } catch (IOException | RuntimeException e) {
            discardAttempt(sock, attempts);
            if (claimed.get()) {
                return ConnectResult.lost(target);
            }
            String msg = e.getMessage() == null || e.getMessage().isEmpty()
                    ? e.getClass().getSimpleName() : e.getMessage();
            return ConnectResult.failed(target, msg);
        }
    }

    private void discardAttempt(Socket sock, Set<Socket> attempts) {
        attempts.remove(sock);
        sockets.remove(sock);
        closeQuietly(sock);
    }

    private void relay(Socket client, Socket upstream) {
        final AtomicBoolean aborted = new AtomicBoolean(false);
        final String method = cfg.METHOD.toLowerCase(Locale.US);
        final Runnable closeBoth = () -> {
            closeQuietly(client);
            closeQuietly(upstream);
        };
        ExecutorService exec = workers;
        if (exec == null) {
            return;
        }
        Future<?> down;
        try {
            down = exec.submit(() -> pump(upstream, client, false, aborted, closeBoth));
        } catch (RejectedExecutionException e) {
            return;
        }

        if ("off".equals(method)) {
            Future<?> up = null;
            try {
                up = exec.submit(() -> pump(client, upstream, true, aborted, closeBoth));
            } catch (RejectedExecutionException e) {
                aborted.set(true);
                closeBoth.run();
            }
            await(up);
            await(down);
            return;
        }

        try {
            byte[] initial = readInitialClient(client);
            if (initial.length > 0 && !aborted.get()) {
                Tls.HelloInfo info = Tls.parseClientHello(initial);
                if (info != null) {
                    int chunks = Shard.sendSharded(upstream, initial, info, cfg, method);
                    bump("sharded_conns", 1);
                    bump("shard_chunks", chunks);
                    bump("bytes_up", initial.length);
                    LogBus.debug("shard: sni=" + info.sni + " hello=" + initial.length
                            + "B -> " + chunks + " segment(s) [" + method + "]");
                } else {
                    upstream.getOutputStream().write(initial);
                    upstream.getOutputStream().flush();
                    bump("bytes_up", initial.length);
                }
            } else if (initial.length == 0 && !aborted.get()) {
                try {
                    upstream.shutdownOutput();
                } catch (IOException ignored) {
                    // peer already closed
                }
            }
        } catch (IOException e) {
            aborted.set(true);
            closeBoth.run();
        }

        if (!aborted.get()) {
            Future<?> up = null;
            try {
                up = exec.submit(() -> pump(client, upstream, true, aborted, closeBoth));
            } catch (RejectedExecutionException e) {
                aborted.set(true);
                closeBoth.run();
            }
            await(up);
        }
        await(down);
    }

    private void pump(Socket src, Socket dst, boolean upstreamDir, AtomicBoolean aborted, Runnable closeBoth) {
        byte[] buf = new byte[BUFFER_SIZE];
        try {
            InputStream in = src.getInputStream();
            OutputStream out = dst.getOutputStream();
            while (!aborted.get() && !stopFlag) {
                int n;
                try {
                    n = in.read(buf);
                } catch (IOException e) {
                    aborted.set(true);
                    break;
                }
                if (n < 0) {
                    break;
                }
                if (n == 0) {
                    continue;
                }
                try {
                    out.write(buf, 0, n);
                    out.flush();
                } catch (IOException e) {
                    aborted.set(true);
                    break;
                }
                bump(upstreamDir ? "bytes_up" : "bytes_down", n);
            }
        } catch (IOException e) {
            aborted.set(true);
        } finally {
            if (aborted.get()) {
                closeBoth.run();
            } else {
                try {
                    dst.shutdownOutput();
                } catch (IOException ignored) {
                    // half-close is best effort
                }
            }
        }
    }

    private static void await(Future<?> future) {
        if (future == null) {
            return;
        }
        try {
            future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ExecutionException ignored) {
            // pump handles its own errors
        }
    }

    private byte[] readInitialClient(Socket client) {
        final int maxBytes = 65536;
        final int idleMs = 200;
        byte[] buf = new byte[4096];
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            InputStream in = client.getInputStream();
            int first = in.read(buf);
            if (first < 0) {
                return new byte[0];
            }
            out.write(buf, 0, first);
            if (Tls.parseClientHello(out.toByteArray()) != null || out.size() >= maxBytes) {
                return out.toByteArray();
            }
            while (out.size() < maxBytes) {
                client.setSoTimeout(idleMs);
                try {
                    int n = in.read(buf);
                    if (n < 0) {
                        break;
                    }
                    if (n == 0) {
                        continue;
                    }
                    out.write(buf, 0, n);
                    if (Tls.parseClientHello(out.toByteArray()) != null) {
                        break;
                    }
                } catch (SocketTimeoutException e) {
                    break;
                } finally {
                    try {
                        client.setSoTimeout(0);
                    } catch (IOException ignored) {
                        // socket closed
                    }
                }
            }
        } catch (IOException e) {
            // return whatever arrived so far
        }
        return out.toByteArray();
    }

    private void healthLoop() {
        try {
            List<TargetPool.Row> rows = pool.probeAll(cfg.PROBE_TIMEOUT, 12, false);
            int online = 0;
            for (TargetPool.Row row : rows) {
                if ("online".equals(row.status)) {
                    online++;
                }
            }
            LogBus.info("health probe: " + online + "/" + rows.size() + " target(s) online");
        } catch (RuntimeException e) {
            LogBus.warn("initial health probe failed: " + e);
        }
        int interval = cfg.HEALTH_INTERVAL;
        while (interval > 0 && !stopFlag) {
            try {
                if (stopLatch.await(interval, TimeUnit.SECONDS)) {
                    break;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            if (!running || stopFlag) {
                break;
            }
            try {
                pool.probeAll(cfg.PROBE_TIMEOUT, 12, false);
            } catch (RuntimeException e) {
                LogBus.debug("health probe failed: " + e);
            }
        }
    }

    public Snapshot snapshot() {
        Snapshot s = new Snapshot();
        synchronized (statsLock) {
            s.connections = connections;
            s.active = active;
            s.failedConns = failedConns;
            s.failovers = failovers;
            s.bytesUp = bytesUp;
            s.bytesDown = bytesDown;
            s.shardedConns = shardedConns;
            s.shardChunks = shardChunks;
            if (startedAt > 0) {
                s.uptime = Math.max(0.0, System.currentTimeMillis() / 1000.0 - startedAt);
            }
        }
        s.running = running;
        s.method = cfg.METHOD;
        int port = localPort > 0 ? localPort : cfg.LISTEN_PORT;
        s.listen = cfg.LISTEN_HOST + ":" + port;
        s.targetsTotal = pool.size();
        s.targetsHealthy = pool.healthyCount();
        s.targetsTested = pool.testedCount();
        s.rows = pool.rows();
        return s;
    }

    private static void closeQuietly(java.io.Closeable c) {
        if (c == null) {
            return;
        }
        try {
            c.close();
        } catch (IOException ignored) {
            // ignore
        }
    }

    private static void closeQuietly(ServerSocket s) {
        if (s == null) {
            return;
        }
        try {
            s.close();
        } catch (IOException ignored) {
            // ignore
        }
    }
}
