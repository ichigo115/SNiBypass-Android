package com.mado3ein.snibypass;

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 4-stage DPI diagnostic classifier + 5-minute DoH cache.
 * Separates DNS poisoning, IP-Block, DPI RST/Drop, Fake-TTL Alert, and clean ServerHello.
 */
public final class DpiDiag {

    private static final long DNS_TTL_MS = 5L * 60L * 1000L;

    private static final class CacheEntry {
        final String ip;
        final String source;
        final long expiresAt;

        CacheEntry(String ip, String source, long expiresAt) {
            this.ip = ip;
            this.source = source;
            this.expiresAt = expiresAt;
        }
    }

    private static final ConcurrentHashMap<String, CacheEntry> DNS_CACHE = new ConcurrentHashMap<>();

    private DpiDiag() {
    }

    public static void clearDnsCache() {
        DNS_CACHE.clear();
    }

    /** Detects common DNS-poisoning / sinkhole IP ranges in Iran. */
    public static boolean isLikelyPoisonedIp(String ip) {
        if (ip == null) {
            return false;
        }
        return ip.startsWith("10.10.34.")
                || "0.0.0.0".equals(ip)
                || "127.0.0.1".equals(ip);
    }

    /** Resolves a domain via DoH (with 5-minute in-memory cache). */
    public static String resolveCached(String host, double timeoutSec) {
        if (host == null || host.isEmpty()) {
            return null;
        }
        if (Config.parseIpv4(host) != null) {
            if (isLikelyPoisonedIp(host)) {
                LogBus.warn("[DIAG:DNS_POISON] IP ورودی مشکوک به مسمومیت DNS است: " + host);
            }
            return host;
        }
        String key = host.toLowerCase(Locale.US);
        long now = System.currentTimeMillis();
        CacheEntry cached = DNS_CACHE.get(key);
        if (cached != null && cached.expiresAt > now) {
            return cached.ip;
        }
        Tester.ResolveResult res = Tester.dohResolve(key, timeoutSec);
        if (res.ip == null) {
            LogBus.error("[DIAG:DNS_FAIL] " + key + " -> DoH و DNS پاسخ ندادند (" + res.note + ")");
            return null;
        }
        if (isLikelyPoisonedIp(res.ip)) {
            LogBus.warn("[DIAG:DNS_POISON] " + key + " -> " + res.ip + " (از طریق " + res.note + ")");
        } else {
            LogBus.debug("[DIAG:DNS_OK] " + key + " -> " + res.ip + " (" + res.note + ")");
        }
        DNS_CACHE.put(key, new CacheEntry(res.ip, res.note, now + DNS_TTL_MS));
        return res.ip;
    }

    public static void logConnectError(String label, IOException e, double elapsedMs) {
        String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        if (e instanceof SocketTimeoutException) {
            LogBus.warn(String.format(Locale.US,
                    "[DIAG:IP_BLOCK] %s (%.0fms) — تایم‌اوت TCP؛ خود IP مسدود است (DPI نیست)",
                    label, elapsedMs));
        } else if (e instanceof ConnectException) {
            LogBus.warn(String.format(Locale.US,
                    "[DIAG:TCP_REFUSED] %s (%.0fms) — اتصال رد شد: %s", label, elapsedMs, msg));
        } else if (e instanceof Socks5.ProxyConnectException) {
            LogBus.warn(String.format(Locale.US,
                    "[DIAG:IP_BLOCK] %s (%.0fms) — %s", label, elapsedMs, msg));
        } else {
            LogBus.warn(String.format(Locale.US,
                    "[DIAG:TCP_ERR] %s (%.0fms) — %s", label, elapsedMs, msg));
        }
    }

    /** Classifies the first bytes (or error) received right after ClientHello. */
    public static String classifyTlsOutcome(byte[] firstChunk, int len, IOException err) {
        if (err != null) {
            String m = err.getMessage() == null ? "" : err.getMessage().toLowerCase(Locale.US);
            if (err instanceof SocketTimeoutException) {
                return "DPI_DROP (بدون پاسخ بعد از ClientHello)";
            }
            if (err instanceof SocketException && (m.contains("reset") || m.contains("broken pipe"))) {
                return "DPI_RST (تزریق RST توسط DPI)";
            }
            return "TLS_ERR (" + (err.getMessage() == null ? err.getClass().getSimpleName() : err.getMessage()) + ")";
        }
        if (len <= 0) {
            return "DPI_EOF (قطع ناگهانی پس از ClientHello)";
        }
        int recordType = firstChunk[0] & 0xFF;
        if (recordType == 0x16) {
            return "TLS_OK";
        }
        if (recordType == 0x15) {
            int desc = len >= 7 ? (firstChunk[6] & 0xFF) : -1;
            return "TLS_ALERT(" + desc + ") — اگر Fake SNI فعال است TTL را کمتر کن";
        }
        return "NON_TLS(0x" + Integer.toHexString(recordType) + ")";
    }

    public static void logFirstTlsResponse(String sni, String dest, String engineTag,
                                           byte[] firstChunk, int len, IOException err, double tlsMs) {
        String host = (sni != null && !sni.isEmpty()) ? sni : dest;
        String outcome = classifyTlsOutcome(firstChunk, len, err);
        if ("TLS_OK".equals(outcome)) {
            LogBus.ok(String.format(Locale.US,
                    "[DIAG:TLS_OK] %s -> %s | %s | ServerHello %.0fms",
                    host, dest, engineTag, tlsMs));
        } else if (outcome.startsWith("DPI_RST")) {
            LogBus.warn(String.format(Locale.US,
                    "[DIAG:DPI_RST] %s | %s (%.0fms) — %s", host, engineTag, tlsMs, outcome));
        } else if (outcome.startsWith("DPI_DROP")) {
            LogBus.warn(String.format(Locale.US,
                    "[DIAG:DPI_DROP] %s | %s — %s", host, engineTag, outcome));
        } else if (outcome.startsWith("TLS_ALERT")) {
            LogBus.warn(String.format(Locale.US,
                    "[DIAG:TLS_ALERT] %s | %s — %s", host, engineTag, outcome));
        } else {
            LogBus.warn(String.format(Locale.US,
                    "[DIAG:%s] %s | %s (%.0fms)", outcome, host, engineTag, tlsMs));
        }
    }
}
