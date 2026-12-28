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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Process manager for the native ByeDPI (libciadpi.so) binary.
 * Provides kernel-level DPI desync techniques (Fake SNI + TTL, OOB, TLS Record Split, Disorder)
 * without root, running inside the app's UID (automatically excluded from VpnService).
 */
public final class CiaDpiEngine {

    public static final class Preset {
        public final String id;
        public final String label;
        public final String argsTemplate;

        Preset(String id, String label, String argsTemplate) {
            this.id = id;
            this.label = label;
            this.argsTemplate = argsTemplate;
        }
    }

    public static final List<Preset> PRESETS = Arrays.asList(
            new Preset(
                    "auto-iran",
                    "Auto Iran (TLSRec+OOB -> Fake TTL 5)",
                    "--tlsrec 1+s --oob 1+s --auto=torst,ssl_err --fake -1 --ttl 5 --fake-sni {SNI} --disorder 1"
            ),
            new Preset(
                    "fake-ttl4",
                    "Fake SNI (TTL 4) + TLS Record Split",
                    "--fake -1 --ttl 4 --fake-sni {SNI} --tlsrec 1+s"
            ),
            new Preset(
                    "fake-ttl6",
                    "Fake SNI (TTL 6) + Disorder",
                    "--fake -1 --ttl 6 --fake-sni {SNI} --disorder 1"
            ),
            new Preset(
                    "oob-tlsrec",
                    "OOB + TLS Record Split (No TTL)",
                    "--tlsrec 1+s --oob 1+s"
            ),
            new Preset(
                    "disorder-split",
                    "Disorder + SNI Split + TLSRec",
                    "--disorder 1 --split 1+s --tlsrec 3+s"
            ),
            new Preset(
                    "fake-ttl8-oob",
                    "Fake SNI (TTL 8) + OOB",
                    "--fake -1 --ttl 8 --fake-sni {SNI} --oob 1+s"
            )
    );

    public static final class Handle {
        public final Process process;
        public final int port;
        public final String presetLabel;

        Handle(Process process, int port, String presetLabel) {
            this.process = process;
            this.port = port;
            this.presetLabel = presetLabel;
        }

        public boolean isAlive() {
            try {
                process.exitValue();
                return false;
            } catch (IllegalThreadStateException e) {
                return true;
            }
        }

        public void stop() {
            try {
                process.destroy();
                long deadline = System.currentTimeMillis() + 300;
                while (System.currentTimeMillis() < deadline && isAlive()) {
                    try {
                        Thread.sleep(25);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                if (isAlive()) {
                    process.destroyForcibly();
                }
            } catch (RuntimeException ignored) {
                // ignore
            }
        }
    }

    private static final Object LOCK = new Object();
    private static Handle activeHandle;

    private CiaDpiEngine() {
    }

    public static File binaryFile(String nativeLibDir) {
        if (nativeLibDir == null || nativeLibDir.trim().isEmpty()) {
            return null;
        }
        return new File(nativeLibDir, "libciadpi.so");
    }

    public static boolean isBinaryAvailable(String nativeLibDir) {
        File f = binaryFile(nativeLibDir);
        return f != null && f.isFile() && f.canExecute();
    }

    public static Preset findPreset(String id) {
        if (id != null) {
            for (Preset p : PRESETS) {
                if (p.id.equalsIgnoreCase(id.trim())) {
                    return p;
                }
            }
        }
        return PRESETS.get(0);
    }

    public static String resolveArgs(Config cfg) {
        String custom = cfg.CIADPI_ARGS == null ? "" : cfg.CIADPI_ARGS.trim();
        String fakeSni = (cfg.FAKE_SNI == null || cfg.FAKE_SNI.trim().isEmpty())
                ? "aparat.com" : cfg.FAKE_SNI.trim();
        String raw = !custom.isEmpty() ? custom : findPreset(cfg.CIADPI_PRESET).argsTemplate;
        return raw.replace("{SNI}", fakeSni);
    }

    public static boolean isActive() {
        synchronized (LOCK) {
            return activeHandle != null && activeHandle.isAlive();
        }
    }

    public static int activePort() {
        synchronized (LOCK) {
            return activeHandle != null && activeHandle.isAlive() ? activeHandle.port : -1;
        }
    }

    public static String activeLabel() {
        synchronized (LOCK) {
            return activeHandle != null && activeHandle.isAlive() ? activeHandle.presetLabel : "off";
        }
    }

    /** Starts the primary ciadpi process for the active VPN session. */
    public static boolean start(String nativeLibDir, Config cfg) {
        stop();
        int port = cfg.CIADPI_PORT > 0 ? cfg.CIADPI_PORT : (cfg.LISTEN_PORT + 1);
        if (port == cfg.LISTEN_PORT || port > 65535) {
            port = 40444;
        }
        String args = resolveArgs(cfg);
        String label = (cfg.CIADPI_ARGS != null && !cfg.CIADPI_ARGS.trim().isEmpty())
                ? "custom" : findPreset(cfg.CIADPI_PRESET).id;
        Handle h = startInstance(nativeLibDir, port, args, label, true);
        if (h == null) {
            return false;
        }
        synchronized (LOCK) {
            activeHandle = h;
        }
        LogBus.ok("ciadpi active on 127.0.0.1:" + port + " | preset=" + label + " | " + args);
        return true;
    }

    public static void stop() {
        Handle h;
        synchronized (LOCK) {
            h = activeHandle;
            activeHandle = null;
        }
        if (h != null) {
            h.stop();
            LogBus.info("ciadpi stopped");
        }
    }

    /** Starts an isolated ciadpi instance (used for both main VPN and AUTO-TEST). */
    public static Handle startInstance(String nativeLibDir, int port, String extraArgs,
                                       String label, boolean logOutput) {
        File bin = binaryFile(nativeLibDir);
        if (bin == null || !bin.isFile()) {
            if (logOutput) {
                LogBus.warn("libciadpi.so not found in nativeLibraryDir — falling back to TLS+SHARD");
            }
            return null;
        }
        List<String> cmd = new ArrayList<>();
        cmd.add(bin.getAbsolutePath());
        cmd.add("-i");
        cmd.add("127.0.0.1");
        cmd.add("-p");
        cmd.add(String.valueOf(port));
        cmd.addAll(tokenize(extraArgs));

        Process proc;
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            proc = pb.start();
        } catch (IOException e) {
            if (logOutput) {
                LogBus.error("ciadpi launch failed: " + e.getMessage());
            }
            return null;
        }

        Handle handle = new Handle(proc, port, label);
        final String[] lastLine = {""};
        Thread reader = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    String trimmed = line.trim();
                    if (!trimmed.isEmpty()) {
                        lastLine[0] = trimmed;
                        if (logOutput) {
                            LogBus.debug("[ciadpi] " + trimmed);
                        }
                    }
                }
            } catch (IOException ignored) {
                // process stopped
            }
        }, "sb-ciadpi-io");
        reader.setDaemon(true);
        reader.start();

        // Wait up to 1.5s for ciadpi to bind 127.0.0.1:port
        long deadline = System.currentTimeMillis() + 1500L;
        while (System.currentTimeMillis() < deadline) {
            if (!handle.isAlive()) {
                if (logOutput) {
                    String detail = lastLine[0].isEmpty() ? ("args: " + extraArgs) : lastLine[0];
                    LogBus.error("ciadpi exited immediately (" + detail + ")");
                }
                return null;
            }
            try (Socket probe = new Socket()) {
                probe.connect(new InetSocketAddress("127.0.0.1", port), 150);
                return handle;
            } catch (IOException e) {
                try {
                    Thread.sleep(40);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        handle.stop();
        if (logOutput) {
            LogBus.error("ciadpi failed to listen on 127.0.0.1:" + port);
        }
        return null;
    }

    public static List<String> tokenize(String raw) {
        List<String> out = new ArrayList<>();
        if (raw == null || raw.trim().isEmpty()) {
            return out;
        }
        StringBuilder cur = new StringBuilder();
        boolean inQuote = false;
        char quoteChar = 0;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (inQuote) {
                if (c == quoteChar) {
                    inQuote = false;
                } else {
                    cur.append(c);
                }
            } else if (c == '"' || c == '\'') {
                inQuote = true;
                quoteChar = c;
            } else if (Character.isWhitespace(c)) {
                if (cur.length() > 0) {
                    out.add(cur.toString());
                    cur.setLength(0);
                }
            } else {
                cur.append(c);
            }
        }
        if (cur.length() > 0) {
            out.add(cur.toString());
        }
        return out;
    }

    public static Map<String, String> presetMap() {
        Map<String, String> map = new LinkedHashMap<>();
        for (Preset p : PRESETS) {
            map.put(p.id, p.label);
        }
        return map;
    }
}
