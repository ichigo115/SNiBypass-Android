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
import java.net.Proxy;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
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
 * End-to-end relay + DPI strategy tester.
 * Keeps original testMethod/dohResolve intact for JVM tests, and adds
 * testCiaDpiStrategy + testSmartRecordSplit for automated Iranian DPI benchmarking.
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
        ResolveResult doh = dohResolveStrict(domain, timeoutSec, Proxy.NO_PROXY);
        if (doh.ip != null) return doh;
        List<String> errors = new ArrayList<>();
        errors.add(doh.note);
        // Only the interactive diagnostic path uses the OS resolver. RelayService never calls this.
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

    static ResolveResult dohResolveStrict(String domain, double timeoutSec, Proxy proxy) {
        List<String> errors = new ArrayList<>();
        // Literal HTTPS endpoints avoid bootstrap DNS. A WARP request uses only the WARP SOCKS proxy.
        String[] endpoints = {"https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"};
        for (String endpoint : endpoints) {
            HttpURLConnection conn = null;
            try {
                String url = endpoint + "?name=" + URLEncoder.encode(domain, "UTF-8") + "&type=A";
                conn = (HttpURLConnection) new URL(url).openConnection(proxy);
                conn.setInstanceFollowRedirects(false);
                conn.setUseCaches(false);
                conn.setConnectTimeout((int) Math.max(500, timeoutSec * 1000));
                conn.setReadTimeout((int) Math.max(500, timeoutSec * 1000));
                conn.setRequestProperty("Accept", "application/dns-json");
                conn.setRequestProperty("User-Agent", "SNiBypass-Android/2.0");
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
                String ip = firstUsableARecord(new JSONObject(body));
                if (ip != null) return new ResolveResult(ip, endpoint);
                errors.add(endpoint + ": no usable A record");
            } catch (Exception e) {
                errors.add(endpoint + ": " + e.getClass().getSimpleName());
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }
        return new ResolveResult(null, String.join("; ", errors));
    }

    static String firstUsableARecord(JSONObject payload) {
        if (payload.optInt("Status", -1) != 0 || payload.optBoolean("TC")) return null;
        JSONArray answers = payload.optJSONArray("Answer");
        if (answers == null) return null;
        for (int i = 0; i < answers.length(); i++) {
            JSONObject ans = answers.optJSONObject(i);
            if (ans != null && ans.optInt("type", 0) == 1) {
                String ip = ans.optString("data", "");
                if (Config.parseIpv4(ip) != null && !DpiDiag.isLikelyPoisonedIp(ip)) return ip;
            }
        }
        return null;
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
        tmp.VPN_DIRECT_MODE = false;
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
            Socket raw = new Socket();
            raw.connect(new InetSocketAddress("127.0.0.1", localPort),
                    (int) Math.max(1000, timeoutSec * 1000));
            raw.setTcpNoDelay(true);
            raw.setSoTimeout((int) Math.max(1000, timeoutSec * 1000));
            tls = wrapAndTestHttps(raw, domain, port, path, timeoutSec, clientContext, result);
        } catch (Exception e) {
            classifyTestException(e, timeoutSec, result);
        } finally {
            closeQuietly(tls);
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

    /** Benchmarks our Java TLS Record Split + Smart SNI Shard directly via SOCKS5. */
    public static TestResult testSmartRecordSplit(Config cfg, String domain, String ip,
                                                  int port, double timeoutSec) {
        TestResult result = new TestResult();
        result.method = "tlsrec+shard";
        result.domain = domain;
        result.target = ip + ":" + port;

        Config tmp = cfg.copy();
        tmp.VPN_DIRECT_MODE = true;
        tmp.METHOD = "shard";
        tmp.TLS_RECORD_SPLIT = true;
        tmp.LISTEN_HOST = "127.0.0.1";
        tmp.LISTEN_PORT = 0;
        tmp.CONNECT_TIMEOUT = Math.min(4.0, Math.max(1.5, timeoutSec / 2.0));
        tmp.HEALTH_INTERVAL = 0;
        tmp.normalize();

        RelayService service = new RelayService(tmp, new TargetPool(new ArrayList<>()));
        SSLSocket tls = null;
        try {
            service.start();
            int localPort = service.getLocalPort();
            Socket raw = Socks5.connectViaSocks5("127.0.0.1", localPort, ip, port,
                    (int) Math.max(1500, timeoutSec * 1000));
            raw.setSoTimeout((int) Math.max(1500, timeoutSec * 1000));
            tls = wrapAndTestHttps(raw, domain, port, "/", timeoutSec, null, result);
        } catch (Exception e) {
            classifyTestException(e, timeoutSec, result);
        } finally {
            closeQuietly(tls);
            result.shards = (int) service.snapshot().shardChunks;
            service.stop();
        }
        return result;
    }

    /** Benchmarks a specific native ciadpi preset (Fake SNI / TTL / OOB / Disorder / TLSRec). */
    public static TestResult testCiaDpiPreset(String nativeLibDir, CiaDpiEngine.Preset preset,
                                              String fakeSni, String domain, String ip,
                                              int port, double timeoutSec) {
        TestResult result = new TestResult();
        result.method = preset.id;
        result.domain = domain;
        result.target = ip + ":" + port;

        int freePort = findFreePort();
        if (freePort <= 0) {
            result.error = "no free local port";
            return result;
        }
        String sni = (fakeSni == null || fakeSni.trim().isEmpty()) ? "aparat.com" : fakeSni.trim();
        String args = preset.argsTemplate.replace("{SNI}", sni);
        CiaDpiEngine.Handle handle = CiaDpiEngine.startInstance(nativeLibDir, freePort, args, preset.id, false);
        if (handle == null) {
            result.error = "ciadpi unavailable";
            return result;
        }
        SSLSocket tls = null;
        try {
            Socket raw = Socks5.connectViaSocks5("127.0.0.1", freePort, ip, port,
                    (int) Math.max(1500, timeoutSec * 1000));
            raw.setSoTimeout((int) Math.max(1500, timeoutSec * 1000));
            tls = wrapAndTestHttps(raw, domain, port, "/", timeoutSec, null, result);
        } catch (Exception e) {
            classifyTestException(e, timeoutSec, result);
        } finally {
            closeQuietly(tls);
            handle.stop();
        }
        return result;
    }

    private static SSLSocket wrapAndTestHttps(Socket raw, String domain, int port, String path,
                                              double timeoutSec, SSLContext clientContext,
                                              TestResult result) throws IOException {
        SSLSocket tls;
        if (clientContext != null) {
            tls = (SSLSocket) clientContext.getSocketFactory().createSocket(raw, domain, port, true);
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
                + "User-Agent: SNiBypass-Android-Test/2.0\r\n"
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
        return tls;
    }

    private static void classifyTestException(Exception e, double timeoutSec, TestResult result) {
        if (e instanceof Socks5.ProxyConnectException) {
            result.error = "IP_BLOCK (" + e.getMessage() + ")";
        } else if (e instanceof SSLException) {
            String m = String.valueOf(e.getMessage());
            String low = m.toLowerCase(Locale.US);
            if (low.contains("reset") || low.contains("closed")) {
                result.error = "DPI_RST (" + trim(m, 80) + ")";
            } else if (low.contains("alert")) {
                result.error = "TLS_ALERT (TTL?) " + trim(m, 70);
            } else {
                result.error = "TLS handshake failed: " + trim(m, 100);
            }
        } else if (e instanceof SocketTimeoutException) {
            result.error = String.format(Locale.US, "DPI_DROP / timeout (%.0fs)", timeoutSec);
        } else if (e instanceof SocketException) {
            result.error = "DPI_RST (" + trim(String.valueOf(e.getMessage()), 80) + ")";
        } else {
            String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            result.error = trim(msg, 140);
        }
    }

    private static int findFreePort() {
        try (ServerSocket ss = new ServerSocket(0)) {
            return ss.getLocalPort();
        } catch (IOException e) {
            return -1;
        }
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try {
                s.close();
            } catch (IOException ignored) {
                // ignore
            }
        }
    }

    private static String trim(String text, int max) {
        if (text == null) {
            return "";
        }
        return text.length() <= max ? text : text.substring(0, max);
    }
}
