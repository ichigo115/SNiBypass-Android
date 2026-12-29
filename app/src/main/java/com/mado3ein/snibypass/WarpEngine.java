package com.mado3ein.snibypass;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Process manager for Cloudflare WARP MASQUE (usque / libwarp.so) over HTTP/2 TCP:443.
 * Runs on 127.0.0.1:40445 for IP-blocked & sanctioned domains/IPs.
 */
public final class WarpEngine {

    public static final int WARP_PORT = 40445;

    private static final List<String> WARP_DOMAINS = Arrays.asList(
            "instagram.com",
            "cdninstagram.com",
            "facebook.com",
            "fbcdn.net",
            "meta.com",
            "gemini.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
            "chatgpt.com",
            "openai.com",
            "claude.ai",
            "telegram.org",
            "t.me",
            "whatsapp.com",
            "whatsapp.net",
            "x.com",
            "twitter.com",
            "twimg.com"
    );

    private static final List<String> WARP_IP_PREFIXES = Arrays.asList(
            "149.154.",
            "91.108."
    );

    private static final Object LOCK = new Object();
    private static Process activeProcess;
    private static volatile boolean warpReady = false;
    private static volatile boolean stopping = false;
    private static volatile int generation = 0;

    private WarpEngine() {
    }

    public static boolean shouldRouteViaWarp(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String h = host.toLowerCase(Locale.US).trim();
        for (String prefix : WARP_IP_PREFIXES) {
            if (h.startsWith(prefix)) {
                return true;
            }
        }
        for (String d : WARP_DOMAINS) {
            if (h.equals(d) || h.endsWith("." + d)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isActive() {
        synchronized (LOCK) {
            if (activeProcess == null) {
                return false;
            }
            try {
                activeProcess.exitValue();
                return false;
            } catch (IllegalThreadStateException e) {
                return true;
            }
        }
    }

    public static int activePort() {
        return (isActive() && warpReady) ? WARP_PORT : -1;
    }
    public static boolean start(String nativeLibDir, File filesDir) {
        stop();
        stopping = false;
        final int myGen = ++generation;

        if (nativeLibDir == null || nativeLibDir.trim().isEmpty()) {
            return false;
        }
        final File bin = new File(nativeLibDir, "libwarp.so");
        if (!bin.isFile()) {
            LogBus.warn("libwarp.so not found — WARP split routing disabled");
            return false;
        }

        final File cacheDir = new File(filesDir, "warp_cache");
        if (!cacheDir.exists()) {
            cacheDir.mkdirs();
        }
        final File configFile = new File(cacheDir, "usque_config.json");

        Thread boot = new Thread(() -> {
            if (!runRegisterIfNeeded(bin, cacheDir, configFile, myGen)) {
                return;
            }
            if (stopping || generation != myGen) {
                return;
            }
            List<String> cmd = new ArrayList<>();
            cmd.add(bin.getAbsolutePath());
            cmd.add("-c");
            cmd.add(configFile.getAbsolutePath());
            cmd.add("socks");
            cmd.add("-b");
            cmd.add("127.0.0.1");
            cmd.add("-p");
            cmd.add(String.valueOf(WARP_PORT));
            cmd.add("--http2");
            cmd.add("-s");
            cmd.add("aparat.com");
            cmd.add("-d");
            cmd.add("1.1.1.1");

            try {
                Process proc = buildProcess(cmd, cacheDir).start();
                synchronized (LOCK) {
                    if (stopping || generation != myGen) {
                        proc.destroy();
                        return;
                    }
                    activeProcess = proc;
                    warpReady = false;
                }
                pipeOutput(proc, "sb-warp-io");
                startProbe(proc, myGen);
                int code = proc.waitFor();
                warpReady = false;
                if (!stopping && generation == myGen) {
                    LogBus.error("WARP MASQUE exited (exitCode=" + code + ")");
                }
            } catch (IOException | InterruptedException e) {
                if (e instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                LogBus.error("WARP MASQUE launch failed: " + e.getMessage());
            }
        }, "sb-warp-boot");
        boot.setDaemon(true);
        boot.start();

        LogBus.info("WARP MASQUE connecting in background (HTTP/2 TCP:443)");
        return true;
    }

    private static boolean runRegisterIfNeeded(File bin, File cacheDir, File configFile, int myGen) {
        if (configFile.isFile() && configFile.length() > 50) {
            return true;
        }
        LogBus.info("[WARP] Registering MASQUE account...");
        List<String> cmd = new ArrayList<>();
        cmd.add(bin.getAbsolutePath());
        cmd.add("-c");
        cmd.add(configFile.getAbsolutePath());
        cmd.add("register");
        cmd.add("--accept-tos");
        try {
            Process reg = buildProcess(cmd, cacheDir).start();
            synchronized (LOCK) {
                if (stopping || generation != myGen) {
                    reg.destroy();
                    return false;
                }
                activeProcess = reg;
            }
            try (OutputStream os = reg.getOutputStream()) {
                os.write("y\n".getBytes(StandardCharsets.UTF_8));
                os.flush();
            } catch (IOException ignored) {
            }
            pipeOutput(reg, "sb-warp-reg");
            int rc = reg.waitFor();
            if (stopping || generation != myGen) {
                return false;
            }
            if (rc == 0 && configFile.isFile() && configFile.length() > 50) {
                LogBus.ok("[WARP] MASQUE account registered");
                return true;
            }
                        LogBus.error("WARP register failed (exitCode=" + rc + ")");
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            LogBus.error("WARP register error: " + e.getMessage());
        }
        return false;
    }

    private static ProcessBuilder buildProcess(List<String> cmd, File cacheDir) {

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.directory(cacheDir);
        pb.environment().put("HOME", cacheDir.getAbsolutePath());
        pb.environment().put("XDG_CACHE_HOME", cacheDir.getAbsolutePath());
        pb.environment().put("TMPDIR", cacheDir.getAbsolutePath());
        pb.redirectErrorStream(true);
        return pb;
    }

    private static void pipeOutput(final Process proc, String threadName) {
        Thread reader = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    String trimmed = line.trim();
                    if (!trimmed.isEmpty()) {
                        LogBus.info("[WARP] " + trimmed);
                    }
                }
            } catch (IOException ignored) {
            }
        }, threadName);
        reader.setDaemon(true);
        reader.start();
    }

    private static void startProbe(final Process proc, final int myGen) {
        Thread probeThread = new Thread(() -> {
            while (!stopping && generation == myGen) {
                synchronized (LOCK) {
                    if (activeProcess != proc) {
                        return;
                    }
                }
                if (!isActive()) {
                    return;
                }
                try (Socket probe = new Socket()) {
                    probe.connect(new InetSocketAddress("127.0.0.1", WARP_PORT), 300);
                    synchronized (LOCK) {
                        if (activeProcess == proc && !stopping && generation == myGen) {
                            warpReady = true;
                        }
                    }
                    LogBus.ok("WARP MASQUE READY on 127.0.0.1:" + WARP_PORT + " (HTTP/2 TCP:443)");
                    return;
                } catch (IOException e) {
                    try {
                        Thread.sleep(500);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }
        }, "sb-warp-probe");
        probeThread.setDaemon(true);
        probeThread.start();
    }

    public static void stop() {
        stopping = true;
        warpReady = false;
        Process p;
        synchronized (LOCK) {
            p = activeProcess;
            activeProcess = null;
        }
        if (p != null) {
            try {
                p.destroy();
            } catch (RuntimeException ignored) {
            }
            LogBus.info("WARP stopped");
        }
    }
}
