package com.mado3ein.snibypass;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Thread-safe target IP pool with health state, cooldowns, latency ordering
 * and smart failover. Shared by the relay, updater and UI.
 */
public final class TargetPool {

    public static final class Target {
        public final String ip;
        public final int port;

        public Target(String ip, int port) {
            this.ip = ip;
            this.port = port;
        }

        public String key() {
            return ip + ":" + port;
        }

        @Override
        public String toString() {
            return key();
        }
    }

    public static final class Row {
        public final String target;
        public final Double latencyMs;
        public final String status;
        public final int fails;
        public final boolean tested;
        public final double cooldown;

        Row(String target, Double latencyMs, String status, int fails, boolean tested, double cooldown) {
            this.target = target;
            this.latencyMs = latencyMs;
            this.status = status;
            this.fails = fails;
            this.tested = tested;
            this.cooldown = cooldown;
        }
    }

    private static final class State {
        Double latencyMs;
        double lastOk;
        double lastFail;
        double lastUsed;
        int fails;
        double cooldownUntil;
        boolean tested;
        boolean lastOkEvent;

        boolean isCooling(double now) {
            return cooldownUntil > now;
        }

        /** Tested but the latest probe or relay attempt failed. */
        boolean isOffline() {
            return tested && !lastOkEvent;
        }

        boolean isHealthy(double now) {
            return !isCooling(now) && !isOffline();
        }

        double latencyOrMax() {
            return latencyMs != null ? latencyMs : 9999.0;
        }

        String status(double now) {
            if (cooldownUntil > now) {
                return "cool " + (int) Math.ceil(cooldownUntil - now) + "s";
            }
            if (!tested) {
                return "untested";
            }
            if (!lastOkEvent) {
                return "offline";
            }
            return "online";
        }
    }

    public static final class ProbeResult {
        public final boolean ok;
        public final Double latencyMs;

        ProbeResult(boolean ok, Double latencyMs) {
            this.ok = ok;
            this.latencyMs = latencyMs;
        }
    }

    private final Object lock = new Object();
    private List<Target> targets = new ArrayList<>();
    private final Map<String, State> states = new LinkedHashMap<>();
    private int rr = 0;

    public TargetPool(List<Target> initial) {
        if (initial != null) {
            targets.addAll(initial);
        }
    }

    public static List<Target> makeTargets(List<String> endpoints, int defaultPort) {
        List<Target> out = new ArrayList<>();
        if (endpoints == null) {
            return out;
        }
        for (String item : endpoints) {
            String ep = Config.normEndpoint(item, defaultPort);
            if (ep == null) {
                continue;
            }
            String[] parts = ep.split(":", 2);
            Target t = new Target(parts[0], Integer.parseInt(parts[1]));
            boolean exists = false;
            for (Target existing : out) {
                if (existing.key().equals(t.key())) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                out.add(t);
            }
        }
        return out;
    }

    public static List<Target> makeTargetsFromTargets(List<Target> items) {
        List<Target> out = new ArrayList<>();
        if (items == null) {
            return out;
        }
        for (Target t : items) {
            if (t == null) {
                continue;
            }
            String ep = Config.normEndpoint(t.ip + ":" + t.port, 443);
            if (ep == null) {
                continue;
            }
            String[] parts = ep.split(":", 2);
            Target nt = new Target(parts[0], Integer.parseInt(parts[1]));
            boolean exists = false;
            for (Target existing : out) {
                if (existing.key().equals(nt.key())) {
                    exists = true;
                    break;
                }
            }
            if (!exists) {
                out.add(nt);
            }
        }
        return out;
    }

    public void setTargets(List<Target> newTargets) {
        synchronized (lock) {
            targets = new ArrayList<>(newTargets == null ? new ArrayList<>() : newTargets);
            Map<String, State> old = new LinkedHashMap<>(states);
            states.clear();
            for (Target t : targets) {
                State st = old.get(t.key());
                states.put(t.key(), st != null ? st : new State());
            }
            rr = 0;
        }
    }

    public List<Target> targets() {
        synchronized (lock) {
            return new ArrayList<>(targets);
        }
    }

    public int size() {
        synchronized (lock) {
            return targets.size();
        }
    }

    private State stateFor(Target t) {
        State st = states.get(t.key());
        if (st == null) {
            st = new State();
            states.put(t.key(), st);
        }
        return st;
    }

    // ------------------------------------------------------------------ health
    public void markOk(Target target, Double latencyMs) {
        synchronized (lock) {
            State st = stateFor(target);
            st.lastOk = nowSec();
            st.lastOkEvent = true;
            st.fails = 0;
            st.cooldownUntil = 0.0;
            st.tested = true;
            if (latencyMs != null) {
                st.latencyMs = latencyMs;
            }
        }
    }

    public void markFail(Target target, double cooldown) {
        synchronized (lock) {
            State st = stateFor(target);
            st.lastFail = nowSec();
            st.lastOkEvent = false;
            st.fails++;
            st.tested = true;
            st.cooldownUntil = st.lastFail + cooldown;
        }
    }

    public void applyProbe(Target target, boolean ok, Double latencyMs) {
        synchronized (lock) {
            State st = stateFor(target);
            st.tested = true;
            if (ok) {
                st.lastOk = nowSec();
                st.lastOkEvent = true;
                st.fails = 0;
                st.cooldownUntil = 0.0;
                st.latencyMs = latencyMs;
            } else {
                st.lastFail = nowSec();
                st.lastOkEvent = false;
                st.fails++;
            }
        }
    }

    public static ProbeResult probeTarget(String ip, int port, double timeoutSec) {
        return timedProbe(ip, port, timeoutSec);
    }

    /** Timed TCP connect probe; returns latency in milliseconds on success. */
    public static ProbeResult timedProbe(String ip, int port, double timeoutSec) {
        Socket sock = new Socket();
        long start = System.nanoTime();
        try {
            sock.connect(new InetSocketAddress(ip, port), (int) Math.max(1, timeoutSec * 1000.0));
            double ms = Math.round(((System.nanoTime() - start) / 1_000_000.0) * 10.0) / 10.0;
            return new ProbeResult(true, ms);
        } catch (IOException | RuntimeException e) {
            return new ProbeResult(false, null);
        } finally {
            try {
                sock.close();
            } catch (IOException ignored) {
                // ignore
            }
        }
    }

    /** Concurrent TCP probe of every target (or only untested/cooling ones). */
    public List<Row> probeAll(double timeoutSec, int workers, boolean onlyUntested) {
        List<Target> snapshot;
        synchronized (lock) {
            snapshot = new ArrayList<>(targets);
            if (onlyUntested) {
                double now = nowSec();
                List<Target> filtered = new ArrayList<>();
                for (Target t : snapshot) {
                    State st = stateFor(t);
                    if (!st.tested || st.cooldownUntil > now) {
                        filtered.add(t);
                    }
                }
                snapshot = filtered;
            }
        }
        if (snapshot.isEmpty()) {
            return rows();
        }
        int n = Math.max(1, Math.min(workers, snapshot.size()));
        List<Thread> threads = new ArrayList<>();
        final Map<String, ProbeResult> results = new LinkedHashMap<>();
        final Object resultLock = new Object();
        final int[] cursor = {0};
        final List<Target> work = snapshot;
        for (int i = 0; i < n; i++) {
            Thread th = new Thread(() -> {
                while (true) {
                    Target t;
                    synchronized (cursor) {
                        if (cursor[0] >= work.size()) {
                            return;
                        }
                        t = work.get(cursor[0]++);
                    }
                    ProbeResult r = timedProbe(t.ip, t.port, timeoutSec);
                    synchronized (resultLock) {
                        results.put(t.key(), r);
                    }
                }
            }, "sb-probe");
            th.setDaemon(true);
            threads.add(th);
            th.start();
        }
        for (Thread th : threads) {
            try {
                th.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        for (Target t : work) {
            ProbeResult r;
            synchronized (resultLock) {
                r = results.get(t.key());
            }
            if (r == null) {
                r = new ProbeResult(false, null);
            }
            applyProbe(t, r.ok, r.latencyMs);
        }
        return rows();
    }

    // ------------------------------------------------------------------ selection
    public List<Target> candidates(int limit) {
        synchronized (lock) {
            double now = nowSec();
            if (targets.isEmpty()) {
                return new ArrayList<>();
            }
            List<Target> healthy = new ArrayList<>();
            List<Target> offline = new ArrayList<>();
            List<Target> cooling = new ArrayList<>();
            for (Target t : targets) {
                State st = stateFor(t);
                if (st.isCooling(now)) {
                    cooling.add(t);
                } else if (st.isOffline()) {
                    offline.add(t);
                } else {
                    healthy.add(t);
                }
            }
            Comparator<Target> byPriority = (a, b) -> {
                State sa = stateFor(a);
                State sb = stateFor(b);
                int c = Integer.compare(sa.fails, sb.fails);
                if (c != 0) {
                    return c;
                }
                return Double.compare(sa.latencyOrMax(), sb.latencyOrMax());
            };
            healthy.sort(byPriority);
            offline.sort(byPriority);
            cooling.sort((a, b) -> {
                State sa = stateFor(a);
                State sb = stateFor(b);
                int c = Double.compare(sa.cooldownUntil, sb.cooldownUntil);
                if (c != 0) {
                    return c;
                }
                return byPriority.compare(a, b);
            });
            // Rotate only the fastest band of truly healthy targets. Targets
            // with a much higher latency keep their (worse) place, and offline
            // or cooling targets are never pulled into the healthy head.
            int n = healthy.size();
            if (n > 1) {
                State best = stateFor(healthy.get(0));
                int minFails = best.fails;
                double latencyCeiling = best.latencyOrMax() * 1.5 + 10.0;
                int band = 0;
                while (band < n) {
                    State st = stateFor(healthy.get(band));
                    if (st.fails != minFails || st.latencyOrMax() > latencyCeiling) {
                        break;
                    }
                    band++;
                }
                if (band > 1) {
                    int start = rr % band;
                    rr = (start + 1) % band;
                    List<Target> rotated = new ArrayList<>(healthy);
                    for (int i = 0; i < band; i++) {
                        rotated.set(i, healthy.get((start + i) % band));
                    }
                    healthy = rotated;
                }
            }
            List<Target> ordered = new ArrayList<>(healthy);
            ordered.addAll(offline);
            ordered.addAll(cooling);
            int lim = Math.max(1, limit);
            List<Target> chosen = new ArrayList<>(ordered.subList(0, Math.min(lim, ordered.size())));
            for (Target t : chosen) {
                stateFor(t).lastUsed = now;
            }
            return chosen;
        }
    }

    public List<Target> sortedByLatency() {
        synchronized (lock) {
            double now = nowSec();
            List<Target> online = new ArrayList<>();
            List<Target> rest = new ArrayList<>();
            for (Target t : targets) {
                State st = stateFor(t);
                boolean ok = st.isHealthy(now);
                if (ok && st.latencyMs != null) {
                    int pos = online.size();
                    for (int i = 0; i < online.size(); i++) {
                        State o = stateFor(online.get(i));
                        if (o.latencyMs == null || st.latencyMs < o.latencyMs) {
                            pos = i;
                            break;
                        }
                    }
                    online.add(pos, t);
                } else {
                    rest.add(t);
                }
            }
            List<Target> ordered = new ArrayList<>(online);
            ordered.addAll(rest);
            targets = ordered;
            Map<String, State> old = new LinkedHashMap<>(states);
            states.clear();
            for (Target t : ordered) {
                State st = old.get(t.key());
                states.put(t.key(), st != null ? st : new State());
            }
            return new ArrayList<>(ordered);
        }
    }

    // ------------------------------------------------------------------ reporting
    public List<Row> rows() {
        synchronized (lock) {
            double now = nowSec();
            List<Row> out = new ArrayList<>();
            for (Target t : targets) {
                State st = stateFor(t);
                out.add(new Row(t.key(), st.latencyMs, st.status(now), st.fails, st.tested,
                        Math.max(0.0, st.cooldownUntil - now)));
            }
            return out;
        }
    }

    public int healthyCount() {
        synchronized (lock) {
            double now = nowSec();
            int count = 0;
            for (Target t : targets) {
                if (stateFor(t).isHealthy(now)) {
                    count++;
                }
            }
            return count;
        }
    }

    public int testedCount() {
        synchronized (lock) {
            int count = 0;
            for (Target t : targets) {
                if (stateFor(t).tested) {
                    count++;
                }
            }
            return count;
        }
    }

    private static double nowSec() {
        return System.currentTimeMillis() / 1000.0;
    }
}
