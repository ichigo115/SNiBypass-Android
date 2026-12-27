package com.mado3ein.snibypass;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * End-to-end relay test: resolves the domain over DoH (or system DNS), starts
 * a temporary relay on an ephemeral loopback port and performs a real TLS
 * handshake + HTTP request through the chosen method.
 */
public final class Tester {

    public static final class TestResult {
        public boolean ok;
        public String method = "";
        public String domain = "";
        public String target = "";
        public Double latencyMs;
        public String httpStatus = "";
        public String error = "";
        public int shards;

        public String line() {
            String state = ok ? "PASS" : "FAIL";
            String extra = !httpStatus.isEmpty() ? httpStatus : error;
            String ms = latencyMs != null ? String.format(Locale.US, "%.0f ms", latencyMs) : "-";
            return String.format(Locale.US, "%-4s  %-9s  %8s  %s", state, method, ms, extra);
        }
    }

    public static final class ResolveResult {
        public final String ip;
        public final String note;

        ResolveResult(String ip, String note) {
            this.ip = ip;
            this.note = note;
        }
    }

    private Tester() {
    }

    public static ResolveResult dohResolve(String domain, double timeoutSec) {
        List<String> errors = new ArrayList<>();
        String[] endpoints = {"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"};
        for (String endpoint : endpoints) {
            HttpURLConnection conn = null;
            try {
                String url = endpoint + "?name=" + URLEncoder.encode(domain, "UTF-8") + "&type=A";
                conn = (HttpURLConnection) new URL(url).openConnection();
                conn.setConnectTimeout((int) Math.max(500, timeoutSec * 1000));
                conn.setReadTimeout((int) Math.max(500, timeoutSec * 1000));
                conn.setRequestProperty("Accept", "application/dns-json");
                conn.setRequestProperty("User-Agent", "SNiBypass-Android/1.0");
                int code = conn.getResponseCode();
                if (code != 200) {
                    errors.add(endpoint + ": HTTP " + code);
                    continue;
                }
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                try (InputStream in = conn.getInputStream()) {
                    byte[] buf = new byte[4096];
                    int n;
                    int total = 0;
                    while ((n = in.read(buf)) >= 0) {
                        total += n;
                        if (total > 65536) {
                            break;
                        }
                        out.write(buf, 0, n);
                    }
                }
                String body = out.toString("UTF-8");
                JSONObject payload = new JSONObject(body);
                JSONArray answers = payload.optJSONArray("Answer");
                if (answers != null) {
                    for (int i = 0; i < answers.length(); i++) {
                        JSONObject ans = answers.optJSONObject(i);
                        if (ans != null && ans.optInt("type", 0) == 1) {
                            String ip = ans.optString("data", "");
                            if (Config.parseIpv4(ip) != null) {
                                return new ResolveResult(ip, endpoint);
                            }
                        }
                    }
                }
                errors.add(endpoint + ": no A record");
            } catch (Exception e) {
                errors.add(endpoint + ": " + e.getClass().getSimpleName());
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }
        try {
            InetAddress[] addrs = InetAddress.getAllByName(domain);
            for (InetAddress addr : addrs) {
                String ip = addr.getHostAddress();
                if (Config.parseIpv4(ip) != null) {
                    return new ResolveResult(ip, "system-dns");
                }
            }
            errors.add("system-dns: no IPv4 record");
        } catch (Exception e) {
            errors.add("system-dns: " + e.getMessage());
        }
        return new ResolveResult(null, String.join("; ", errors));
    }

    public static ResolveResult resolve(String domain, double timeoutSec) {
        return dohResolve(domain, timeoutSec);
    }

    private static boolean knownMethod(String method) {
        for (String m : Config.METHODS) {
            if (m.equals(method)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Starts a temporary relay with {@code method} and makes a real HTTPS
     * request through it using the platform's certificate trust store.
     */
    public static TestResult testMethod(Config cfg, String method, String domain, String ip,
                                        int port, double timeoutSec, String path) {
        SSLContext ctx;
        try {
            ctx = SSLContext.getDefault();
        } catch (Exception e) {
            ctx = null;
        }
        return testMethod(cfg, method, domain, ip, port, timeoutSec, path, ctx);
    }

    /**
     * Package-private hook that accepts a custom client context. Only the JVM
     * tests use it (with a self-signed loopback server); production code above
     * always validates certificates against the system trust store.
     */
    static TestResult testMethod(Config cfg, String method, String domain, String ip,
                                 int port, double timeoutSec, String path, SSLContext clientContext) {
        String m = method == null ? "" : method.toLowerCase(Locale.US);
        TestResult result = new TestResult();
        result.method = m;
        result.domain = domain;
        result.target = ip + ":" + port;
        if (!knownMethod(m)) {
            result.error = "unknown method '" + m + "'";
            return result;
        }
        Config tmp = cfg.copy();
        tmp.METHOD = m;
        tmp.LISTEN_HOST = "127.0.0.1";
        tmp.LISTEN_PORT = 0;
        tmp.TARGET_IPS = new ArrayList<>(Collections.singletonList(ip + ":" + port));
        tmp.TARGET_IP = ip;
        tmp.TARGET_PORT = port;
        tmp.CONNECT_RETRIES = 1;
        tmp.CONNECT_TIMEOUT = Math.min(tmp.CONNECT_TIMEOUT, Math.max(1.0, timeoutSec / 2.0));
        tmp.HEALTH_INTERVAL = 0;
        tmp.PROBE_TIMEOUT = 1.5;
        tmp.AUTO_UPDATE_ON_START = false;
        tmp.normalize();

        TargetPool pool = new TargetPool(TargetPool.makeTargets(
                new ArrayList<>(Collections.singletonList(ip + ":" + port)), port));
        RelayService service = new RelayService(tmp, pool);
        SSLSocket tls = null;
        long started = System.nanoTime();
        try {
            service.start();
            int localPort = service.getLocalPort();
            if (localPort <= 0) {
                throw new IllegalStateException("test relay did not open a local port");
            }
            SSLContext ctx = clientContext;
            Socket raw = new Socket();
            raw.connect(new InetSocketAddress("127.0.0.1", localPort),
                    (int) Math.max(1000, timeoutSec * 1000));
            raw.setTcpNoDelay(true);
            raw.setSoTimeout((int) Math.max(1000, timeoutSec * 1000));
            if (ctx != null) {
                tls = (SSLSocket) ctx.getSocketFactory().createSocket(raw, domain, port, true);
            } else {
                tls = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
                        .createSocket(raw, domain, port, true);
            }
            tls.setSoTimeout((int) Math.max(1000, timeoutSec * 1000));
            long tlsStart = System.nanoTime();
            tls.startHandshake();
            double handshakeMs = Math.round(((System.nanoTime() - tlsStart) / 1_000_000.0) * 10.0) / 10.0;

            String request = "GET " + path + " HTTP/1.1\r\n"
                    + "Host: " + domain + "\r\n"
                    + "User-Agent: SNiBypass-Android-Test/1.0\r\n"
                    + "Accept: */*\r\n"
                    + "Connection: close\r\n\r\n";
            OutputStream out = tls.getOutputStream();
            out.write(request.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            ByteArrayOutputStream data = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            InputStream in = tls.getInputStream();
            while (data.size() < 8192) {
                try {
                    int n = in.read(buf, 0, Math.min(buf.length, 8192 - data.size()));
                    if (n < 0) {
                        break;
                    }
                    data.write(buf, 0, n);
                } catch (SocketTimeoutException e) {
                    break;
                }
            }
            result.latencyMs = handshakeMs;
            byte[] bytes = data.toByteArray();
            if (bytes.length >= 5 && new String(bytes, 0, 5, StandardCharsets.US_ASCII).equals("HTTP/")) {
                String head = new String(bytes, StandardCharsets.ISO_8859_1);
                int eol = head.indexOf("\r\n");
                result.httpStatus = (eol >= 0 ? head.substring(0, eol) : head).trim();
                result.ok = true;
            } else if (bytes.length > 0) {
                result.httpStatus = bytes.length + " bytes (non-HTTP reply)";
                result.ok = true;
            } else {
                result.error = "TLS handshake ok but empty reply (DPI reset or server closed)";
            }
        } catch (SSLException e) {
            result.error = "TLS handshake failed: " + trim(String.valueOf(e.getMessage()), 120);
        } catch (SocketTimeoutException e) {
            result.error = String.format(Locale.US, "timeout after %.0fs", timeoutSec);
        } catch (Exception e) {
            String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            result.error = trim(msg, 160);
        } finally {
            if (tls != null) {
                try {
                    tls.close();
                } catch (IOException ignored) {
                    // ignore
                }
            }
            try {
                result.shards = (int) service.snapshot().shardChunks;
            } catch (RuntimeException ignored) {
                result.shards = 0;
            }
            service.stop();
            if (result.latencyMs == null && result.ok) {
                result.latencyMs = Math.round(((System.nanoTime() - started) / 1_000_000.0) * 10.0) / 10.0;
            }
        }
        return result;
    }

    private static String trim(String text, int max) {
        if (text == null) {
            return "";
        }
        return text.length() <= max ? text : text.substring(0, max);
    }
}
