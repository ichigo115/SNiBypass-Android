package com.mado3ein.snibypass;

import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Rootless ClientHello sharding + TLS Record Splitting.
 * Existing buildSegments/plan/sendSharded remain 100% byte-exact for unit tests;
 * sendSmartSniSplit adds RFC-compliant TLS Record Splitting right inside the SNI
 * plus SNI-focused TCP segmentation for maximum Java-layer DPI resistance.
 */
public final class Shard {

    public static final double SHARD_BUDGET_MS = 100.0;
    public static final double SHARD_MAX_BUDGET_MS = 150.0;

    public static final class Segment {
        public final byte[] data;
        public final double delayMs;

        public Segment(byte[] data, double delayMs) {
            this.data = data;
            this.delayMs = delayMs;
        }
    }

    private Shard() {
    }

    public static List<Segment> buildSegments(byte[] payload, Tls.HelloInfo info,
                                              int chunkMin, int chunkMax,
                                              double delayMinMs, double delayMaxMs,
                                              int pad, Random rng) {
        List<Segment> out = new ArrayList<>();
        if (payload == null || payload.length == 0) {
            return out;
        }
        if (info == null) {
            out.add(new Segment(payload.clone(), 0.0));
            return out;
        }
        int cmin = Math.max(1, chunkMin);
        int cmax = Math.max(cmin, chunkMax);
        double dmin = Math.max(0.0, delayMinMs);
        double dmax = Math.max(dmin, delayMaxMs);
        Random rand = rng != null ? rng : ThreadLocalRandom.current();

        int cut = Math.min(payload.length, Math.max(1, info.sniEnd + Math.max(0, pad)));
        int offset = 0;
        while (offset < cut) {
            int remaining = cut - offset;
            int size;
            if (remaining <= cmax) {
                size = remaining;
            } else {
                size = cmin + rand.nextInt(cmax - cmin + 1);
                if (remaining - size < cmin) {
                    int alt = remaining - cmin;
                    if (alt >= cmin && alt <= cmax) {
                        size = alt;
                    }
                }
            }
            int end = offset + Math.min(size, remaining);
            byte[] chunk = new byte[end - offset];
            System.arraycopy(payload, offset, chunk, 0, chunk.length);
            offset += chunk.length;
            double delay = offset < payload.length ? dmin + rand.nextDouble() * (dmax - dmin) : 0.0;
            out.add(new Segment(chunk, delay));
        }
        if (offset < payload.length) {
            byte[] rest = new byte[payload.length - offset];
            System.arraycopy(payload, offset, rest, 0, rest.length);
            out.add(new Segment(rest, 0.0));
        }
        return out;
    }

    public static double budgetFor(String method) {
        String m = method == null ? "" : method.toLowerCase(Locale.US);
        return "shard-max".equals(m) ? SHARD_MAX_BUDGET_MS : SHARD_BUDGET_MS;
    }

    public static List<Segment> fitBudget(List<Segment> segments, double budgetMs) {
        if (segments == null || segments.isEmpty()) {
            return segments;
        }
        double total = 0.0;
        for (Segment seg : segments) {
            total += Math.max(0.0, seg.delayMs);
        }
        if (budgetMs <= 0.0) {
            List<Segment> noDelay = new ArrayList<>(segments.size());
            for (Segment seg : segments) {
                noDelay.add(new Segment(seg.data, 0.0));
            }
            return noDelay;
        }
        if (total <= budgetMs) {
            return segments;
        }
        double scale = budgetMs / total;
        List<Segment> out = new ArrayList<>(segments.size());
        for (Segment seg : segments) {
            out.add(new Segment(seg.data, Math.max(0.0, seg.delayMs) * scale));
        }
        return out;
    }

    public static List<Segment> plan(byte[] payload, Tls.HelloInfo info, Config cfg,
                                     String method, Random rng) {
        String m = (method == null ? cfg.METHOD : method).toLowerCase(Locale.US);
        double[] profile = cfg.shardProfile(m);
        List<Segment> segments = buildSegments(payload, info,
                (int) profile[0], (int) profile[1], profile[2], profile[3], 4, rng);
        return fitBudget(segments, budgetFor(m));
    }

    public static int sendSharded(Socket upstream, byte[] payload, Tls.HelloInfo info,
                                  Config cfg, String method) throws IOException {
        String m = (method == null ? cfg.METHOD : method).toLowerCase(Locale.US);
        OutputStream out = upstream.getOutputStream();
        if ("off".equals(m) || info == null) {
            out.write(payload);
            out.flush();
            return 1;
        }
        try {
            upstream.setTcpNoDelay(true);
        } catch (IOException ignored) {
            // best effort
        }
        List<Segment> segments = plan(payload, info, cfg, m, null);
        long budgetNs = (long) (budgetFor(m) * 1_000_000.0);
        long startedNs = System.nanoTime();
        for (Segment seg : segments) {
            out.write(seg.data);
            out.flush();
            if (seg.delayMs > 0) {
                long remainingNs = budgetNs - (System.nanoTime() - startedNs);
                if (remainingNs <= 0) {
                    continue;
                }
                sleepMs(Math.min(seg.delayMs, remainingNs / 1_000_000.0));
            }
        }
        return segments.size();
    }

    /**
     * Splits a single TLS Handshake record (0x16) into TWO valid TLS Handshake records
     * right in the middle of the SNI hostname, so DPI engines that reassemble TCP streams
     * still see a 5-byte TLS record header interrupting the SNI bytes.
     */
    public static byte[] splitTlsRecord(byte[] payload, Tls.HelloInfo info) {
        if (payload == null || payload.length < 16 || info == null) {
            return payload;
        }
        if ((payload[0] & 0xFF) != 0x16) {
            return payload;
        }
        int recLen = ((payload[3] & 0xFF) << 8) | (payload[4] & 0xFF);
        if (recLen <= 10 || 5 + recLen > payload.length) {
            return payload;
        }
        int sniLen = info.sni == null ? 0 : info.sni.length();
        int sniStart = Math.max(6, info.sniEnd - sniLen);
        int splitAt = sniStart + Math.max(1, sniLen / 2);
        if (splitAt <= 5 || splitAt >= 5 + recLen) {
            splitAt = Math.min(5 + recLen - 1, Math.max(6, info.sniEnd - 1));
        }
        if (splitAt <= 5 || splitAt >= 5 + recLen) {
            return payload;
        }

        int len1 = splitAt - 5;
        int len2 = recLen - len1;
        int trailing = payload.length - (5 + recLen);

        byte[] out = new byte[payload.length + 5];
        // Record 1 header + body
        out[0] = payload[0];
        out[1] = payload[1];
        out[2] = payload[2];
        out[3] = (byte) ((len1 >> 8) & 0xFF);
        out[4] = (byte) (len1 & 0xFF);
        System.arraycopy(payload, 5, out, 5, len1);

        // Record 2 header + body
        int p2 = 5 + len1;
        out[p2] = payload[0];
        out[p2 + 1] = payload[1];
        out[p2 + 2] = payload[2];
        out[p2 + 3] = (byte) ((len2 >> 8) & 0xFF);
        out[p2 + 4] = (byte) (len2 & 0xFF);
        System.arraycopy(payload, splitAt, out, p2 + 5, len2);

        if (trailing > 0) {
            System.arraycopy(payload, 5 + recLen, out, p2 + 5 + len2, trailing);
        }
        return out;
    }

    /**
     * High-power Java DPI bypass: splits the TLS record across the SNI, sends the prefix
     * quickly, then focuses tight 1-3 byte TCP shards with real delays strictly across
     * the SNI zone so large post-quantum ClientHellos never exhaust the pacing budget early.
     */
    public static int sendSmartSniSplit(Socket upstream, byte[] payload, Tls.HelloInfo info,
                                        Config cfg) throws IOException {
        OutputStream out = upstream.getOutputStream();
        if (info == null) {
            out.write(payload);
            out.flush();
            return 1;
        }
        try {
            upstream.setTcpNoDelay(true);
        } catch (IOException ignored) {
            // best effort
        }

        byte[] wire = cfg.TLS_RECORD_SPLIT ? splitTlsRecord(payload, info) : payload;
        int extra = wire.length - payload.length;
        int sniLen = info.sni == null ? 0 : info.sni.length();
        int zoneStart = Math.max(0, info.sniEnd - sniLen - 2);
        int zoneEnd = Math.min(wire.length, info.sniEnd + extra + 4);

        int chunks = 0;
        Random rng = ThreadLocalRandom.current();

        // 1. Send everything before SNI quickly in 1-2 writes (preserves budget for SNI!)
        if (zoneStart > 0) {
            out.write(wire, 0, zoneStart);
            out.flush();
            chunks++;
            sleepMs(2.0 + rng.nextDouble() * 3.0);
        }

        // 2. Fragment the SNI zone (+ injected TLS record header) into 1-3 byte TCP segments
        int pos = zoneStart;
        long startedNs = System.nanoTime();
        long budgetNs = (long) (140.0 * 1_000_000.0);
        while (pos < zoneEnd) {
            int step = Math.min(zoneEnd - pos, 1 + rng.nextInt(3));
            out.write(wire, pos, step);
            out.flush();
            pos += step;
            chunks++;
            long remNs = budgetNs - (System.nanoTime() - startedNs);
            if (pos < wire.length && remNs > 0) {
                double d = 3.0 + rng.nextDouble() * 5.0;
                sleepMs(Math.min(d, remNs / 1_000_000.0));
            }
        }

        // 3. Send trailing extensions immediately
        if (pos < wire.length) {
            out.write(wire, pos, wire.length - pos);
            out.flush();
            chunks++;
        }
        return chunks;
    }

    public static void sleepMs(double delayMs) {
        if (delayMs <= 0) {
            return;
        }
        long whole = (long) delayMs;
        int nanos = (int) Math.round((delayMs - whole) * 1_000_000.0);
        if (nanos >= 1_000_000) {
            whole += 1;
            nanos = 0;
        }
        try {
            Thread.sleep(whole, nanos);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
