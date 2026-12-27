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
 * Rootless ClientHello sharding. The real ClientHello is written as many tiny
 * TCP segments (TCP_NODELAY) up to the end of the SNI, with a short jittered
 * delay between them; the remaining bytes are sent untouched. The bytes on
 * the wire always concatenate back to the exact original ClientHello.
 */
public final class Shard {

    /**
     * Wall-clock ceiling for the pacing delays of one ClientHello. Without a
     * ceiling, shard-max on a real (large) ClientHello with the SNI near the
     * end produces 500-900 one-byte segments x 4-15 ms = many seconds, which
     * makes clients time out. The budget only scales delays down when the
     * full jittered plan would exceed it; small hellos keep the exact profile.
     *
     * Kept deliberately short: every new TLS connection waits for this
     * pacing before the ClientHello leaves the relay, and even 0.6-1.4 s per
     * connection made apps feel like they were connecting late. Large modern
     * hellos are still split into 1-2 byte TCP segments; only the gaps shrink.
     * shard-max keeps a 0.15 s ceiling and the default shard a 0.1 s ceiling
     * so a tunnel comes up without a perceptible pause.
     */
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
                // Avoid leaving a tiny tail (< cmin) after this fragment when the
                // same cut can be split cleanly into two in-range fragments.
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
            // Delay only when another segment follows, so the last write is prompt.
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

    /** Total pacing budget (ms) for a method. */
    public static double budgetFor(String method) {
        String m = method == null ? "" : method.toLowerCase(Locale.US);
        return "shard-max".equals(m) ? SHARD_MAX_BUDGET_MS : SHARD_BUDGET_MS;
    }

    /**
     * Scales the planned delays down proportionally when their sum exceeds
     * {@code budgetMs}; the chunk bytes (and the 1-2 byte shard-max sizes) are
     * never changed. When the plan already fits, the segments are returned
     * with their original jittered delays.
     */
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

    /** Builds the shard plan for a method, including the total-time budget. */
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
                // Hard wall-clock cap: sleep() can overshoot on phones, so a
                // request is never allowed to stretch past the budget. Once
                // the budget is spent the remaining pieces still go out as
                // separate writes (TCP_NODELAY) but without further pauses.
                long remainingNs = budgetNs - (System.nanoTime() - startedNs);
                if (remainingNs <= 0) {
                    continue;
                }
                sleepMs(Math.min(seg.delayMs, remainingNs / 1_000_000.0));
            }
        }
        return segments.size();
    }

    /** Sub-millisecond friendly sleep used between fragments. */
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
