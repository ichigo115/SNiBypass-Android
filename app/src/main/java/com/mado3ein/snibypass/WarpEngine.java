package com.mado3ein.snibypass;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Process manager for the native Cloudflare WARP (libwarp.so / warp-plus) binary.
 * Runs on 127.0.0.1:40445 for IP-blocked & sanctioned domains (Instagram, Gemini, Telegram, etc.).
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

    private static final Object LOCK = new Object();
    private static Process activeProcess;

    private WarpEngine() {
    }

    public static boolean shouldRouteViaWarp(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String h = host.toLowerCase(Locale.US).trim();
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
        return isActive() ? WARP_PORT : -1;
    }
    public static boolean start(String nativeLibDir, File filesDir) {
        stop();
        if (nativeLibDir == null || nativeLibDir.trim().isEmpty()) {
            return false;
        }
        File bin = new File(nativeLibDir, "libwarp.so");
        if (!bin.isFile()) {
            LogBus.warn("libwarp.so not found — WARP split routing disabled");
            return false;
        }

        File cacheDir = new File(filesDir, "warp_cache");
        if (!cacheDir.exists()) {
            cacheDir.mkdirs();
        }

        List<String> cmd = new ArrayList<>();
        cmd.add(bin.getAbsolutePath());
        cmd.add("-b");
        cmd.add("127.0.0.1:" + WARP_PORT);
        cmd.add("--cache-dir");
        cmd.add(cacheDir.getAbsolutePath());
        cmd.add("--scan");

        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.directory(cacheDir);
            pb.environment().put("HOME", cacheDir.getAbsolutePath());
            pb.environment().put("XDG_CACHE_HOME", cacheDir.getAbsolutePath());
            pb.environment().put("TMPDIR", cacheDir.getAbsolutePath());
            pb.redirectErrorStream(true);
            Process proc = pb.start();
            synchronized (LOCK) {
                activeProcess = proc;
            }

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
            }, "sb-warp-io");
            reader.setDaemon(true);
            reader.start();
            // Wait up to 4s for WARP SOCKS5 to bind
            long deadline = System.currentTimeMillis() + 4000L;
            while (System.currentTimeMillis() < deadline && isActive()) {
                try (Socket probe = new Socket()) {
                    probe.connect(new InetSocketAddress("127.0.0.1", WARP_PORT), 200);
                    LogBus.ok("WARP active on 127.0.0.1:" + WARP_PORT + " (Split Routing ready)");
                    return true;
                } catch (IOException e) {
                    try {
                        Thread.sleep(150);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            if (isActive()) {
                LogBus.info("WARP starting in background on 127.0.0.1:" + WARP_PORT);
                return true;
            } else {
                int code = -1;
                try {
                    code = proc.exitValue();
                } catch (IllegalThreadStateException ignored) {
                }
                LogBus.error("WARP exited immediately (exitCode=" + code + ")");
            }
        } catch (IOException e) {
            LogBus.error("WARP launch failed: " + e.getMessage());
        }
        return false;
    }

    public static void stop() {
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
