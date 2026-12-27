package com.mado3ein.snibypass;

import org.json.JSONArray;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pulls fresh target IPs from GitHub (or any URL / local file), filters out
 * Cloudflare / invalid / private IPs, optionally probes and saves atomically.
 * Nothing is written when an update fails or yields zero usable IPs.
 */
public final class Updater {

    public interface Progress {
        void onProgress(String message);
    }

    public static final class SourceResult {
        public final String source;
        public final boolean ok;
        public final long bytes;
        public final String error;

        SourceResult(String source, boolean ok, long bytes, String error) {
            this.source = source;
            this.ok = ok;
            this.bytes = bytes;
            this.error = error == null ? "" : error;
        }
    }

    public static final class ParseStats {
        public int raw;
        public int valid;
        public int excludedCloudflare;
        public int excludedPrivate;
        public int excludedInvalid;
        public int duplicates;
    }

    public static final class UpdateReport {
        public boolean ok;
        public boolean verified;
        public final List<SourceResult> sources = new ArrayList<>();
        public final ParseStats stats = new ParseStats();
        public int candidates;
        public int alive;
        public List<TargetPool.Target> targets = new ArrayList<>();
        public final Map<String, Double> latencies = new LinkedHashMap<>();
        public final List<String> errors = new ArrayList<>();
        public double elapsed;
        public boolean saved;

        public int sourcesOk() {
            int n = 0;
            for (SourceResult s : sources) {
                if (s.ok) n++;
            }
            return n;
        }
    }

    private static final int MAX_SOURCE_BYTES = 2 * 1024 * 1024;
    private static final String USER_AGENT = "SNiBypass-Android/1.0 (+https://t.me/DevMado3ein)";
    private static final Pattern IPV4_RE = Pattern.compile(
            "(?<![\\d.])(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d{1,5})?(?![\\d.])");
    private static final String[] JSON_PREFERRED = {
            "TARGET_IPS", "target_ips", "ips", "IPs", "servers", "proxies", "list", "data", "results", "nodes"};

    private Updater() {
    }

    // ------------------------------------------------------------------ URLs
    public static String normalizeSourceUrl(String source) {
        String text = source == null ? "" : source.trim();
        if (text.length() >= 2 && (text.startsWith("\"") && text.endsWith("\"") || text.startsWith("'") && text.endsWith("'"))) {
            text = text.substring(1, text.length() - 1).trim();
        }
        if (text.isEmpty()) {
            return "";
        }
        text = text.replace(" ", "%20");
        Matcher m = Pattern.compile("^https?://(?:www\\.)?github\\.com/([^/]+)/([^/]+)/blob/(.+)$", Pattern.CASE_INSENSITIVE).matcher(text);
        if (m.matches()) {
            return "https://raw.githubusercontent.com/" + m.group(1) + "/" + m.group(2) + "/" + m.group(3);
        }
        m = Pattern.compile("^https?://(?:www\\.)?github\\.com/([^/]+)/([^/]+)/?$", Pattern.CASE_INSENSITIVE).matcher(text);
        if (m.matches()) {
            return "https://raw.githubusercontent.com/" + m.group(1) + "/" + m.group(2) + "/HEAD/README.md";
        }
        m = Pattern.compile("^https?://gist\\.github\\.com/([^/]+)/([^/]+)/?$", Pattern.CASE_INSENSITIVE).matcher(text);
        if (m.matches()) {
            return "https://gist.githubusercontent.com/" + m.group(1) + "/" + m.group(2) + "/raw";
        }
        if (text.startsWith("github.com/")) {
            return normalizeSourceUrl("https://" + text);
        }
        return text;
    }

    /** Adds a cache-buster to GitHub raw URLs so a new commit is seen immediately. */
    public static String freshFetchUrl(String url) {
        try {
            URL u = new URL(url);
            String host = u.getHost();
            if (!"raw.githubusercontent.com".equalsIgnoreCase(host) && !"gist.githubusercontent.com".equalsIgnoreCase(host)) {
                return url;
            }
            String query = u.getQuery();
            String stamp = "t=" + System.currentTimeMillis();
            String fresh = query == null || query.isEmpty() ? stamp : query + "&" + stamp;
            String file = u.getFile();
            int q = file.indexOf('?');
            String path = q >= 0 ? file.substring(0, q) : file;
            return u.getProtocol() + "://" + u.getAuthority() + path + "?" + fresh;
        } catch (Exception e) {
            return url;
        }
    }

    // ------------------------------------------------------------------ fetching
    public static SourceResult fetchSource(String source, double timeout) {
        return readSourceText(source, timeout).result;
    }

    private static final class Fetch {
        final String text;
        final SourceResult result;

        Fetch(String text, SourceResult result) {
            this.text = text;
            this.result = result;
        }
    }

    private static Fetch readSourceText(String source, double timeout) {
        String url = normalizeSourceUrl(source);
        if (url.isEmpty()) {
            return new Fetch(null, new SourceResult(source, false, 0, "empty source"));
        }
        if (url.toLowerCase(Locale.US).startsWith("file://") || !url.toLowerCase(Locale.US).matches("^https?://.*")) {
            String rawPath = url.toLowerCase(Locale.US).startsWith("file://") ? url.substring(7) : url;
            File file = new File(rawPath);
            try (FileInputStream in = new FileInputStream(file)) {
                byte[] data = readLimited(in, MAX_SOURCE_BYTES);
                if (data == null) {
                    return new Fetch(null, new SourceResult(source, false, 0, "source is larger than 2 MB"));
                }
                return new Fetch(decodeUtf8(data), new SourceResult(source, true, data.length, ""));
            } catch (IOException e) {
                return new Fetch(null, new SourceResult(source, false, 0, "cannot read local file: " + e.getMessage()));
            }
        }
        HttpURLConnection conn = null;
        try {
            String current = freshFetchUrl(url);
            for (int hop = 0; hop < 5; hop++) {
                URL u = new URL(current);
                conn = (HttpURLConnection) u.openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout((int) Math.max(1000, timeout * 1000));
                conn.setReadTimeout((int) Math.max(1000, timeout * 1000));
                conn.setRequestProperty("User-Agent", USER_AGENT);
                conn.setRequestProperty("Accept", "application/json, text/plain, */*");
                conn.setRequestProperty("Cache-Control", "no-cache");
                int code = conn.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String location = conn.getHeaderField("Location");
                    conn.disconnect();
                    if (location == null || location.isEmpty()) {
                        return new Fetch(null, new SourceResult(source, false, 0, "redirect without Location"));
                    }
                    current = new URL(new URL(current), location).toString();
                    continue;
                }
                if (code < 200 || code >= 300) {
                    return new Fetch(null, new SourceResult(source, false, 0, "HTTP " + code));
                }
                try (InputStream in = conn.getInputStream()) {
                    byte[] data = readLimited(in, MAX_SOURCE_BYTES);
                    if (data == null) {
                        return new Fetch(null, new SourceResult(source, false, 0, "source is larger than 2 MB"));
                    }
                    return new Fetch(decodeUtf8(data), new SourceResult(source, true, data.length, ""));
                }
            }
            return new Fetch(null, new SourceResult(source, false, 0, "too many redirects"));
        } catch (IOException e) {
            return new Fetch(null, new SourceResult(source, false, 0, "network error: " + e.getMessage()));
        } catch (RuntimeException e) {
            return new Fetch(null, new SourceResult(source, false, 0, e.getClass().getSimpleName() + ": " + e.getMessage()));
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static byte[] readLimited(InputStream in, int max) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int n;
        while ((n = in.read(buf)) >= 0) {
            total += n;
            if (total > max) {
                return null;
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }

    private static String decodeUtf8(byte[] data) {
        String text = new String(data, StandardCharsets.UTF_8);
        if (text.startsWith("\uFEFF")) {
            text = text.substring(1);
        }
        return text;
    }

    // ------------------------------------------------------------------ parsing
    private static List<String> extractJsonItems(Object data, int depth) {
        List<String> out = new ArrayList<>();
        if (depth > 6 || data == null || data == JSONObject.NULL) {
            return out;
        }
        if (data instanceof String) {
            out.add((String) data);
            return out;
        }
        if (data instanceof JSONArray) {
            JSONArray arr = (JSONArray) data;
            for (int i = 0; i < arr.length(); i++) {
                Object item = arr.opt(i);
                if (item instanceof String) {
                    out.add((String) item);
                } else if (item instanceof JSONObject) {
                    JSONObject obj = (JSONObject) item;
                    boolean picked = false;
                    for (String key : new String[]{"ip", "address", "server", "host", "addr", "endpoint"}) {
                        if (obj.has(key) && !obj.isNull(key)) {
                            String value = obj.optString(key, "").trim();
                            if (!value.isEmpty()) {
                                Object port = obj.opt("port");
                                String entry = value;
                                if (port != null && port != JSONObject.NULL && !String.valueOf(port).isEmpty() && !value.contains(":")) {
                                    entry = value + ":" + port;
                                }
                                out.add(entry);
                                picked = true;
                                break;
                            }
                        }
                    }
                    if (!picked) {
                        out.addAll(extractJsonItems(obj, depth + 1));
                    }
                } else {
                    out.addAll(extractJsonItems(item, depth + 1));
                }
            }
            return out;
        }
        if (data instanceof JSONObject) {
            JSONObject obj = (JSONObject) data;
            for (String key : JSON_PREFERRED) {
                if (obj.has(key) && !obj.isNull(key)) {
                    Object v = obj.opt(key);
                    if (v instanceof JSONArray || v instanceof JSONObject) {
                        out.addAll(extractJsonItems(v, depth + 1));
                        if (!out.isEmpty()) {
                            return out;
                        }
                    }
                }
            }
            java.util.Iterator<String> it = obj.keys();
            while (it.hasNext()) {
                String key = it.next();
                Object value = obj.opt(key);
                if (value instanceof String) {
                    Matcher m = IPV4_RE.matcher((String) value);
                    if (m.find()) {
                        out.add((String) value);
                    }
                } else if (value instanceof JSONArray || value instanceof JSONObject) {
                    out.addAll(extractJsonItems(value, depth + 1));
                }
            }
        }
        return out;
    }

    private static List<String> entriesFromText(String text) {
        List<String> entries = new ArrayList<>();
        String stripped = text == null ? "" : text.trim();
        if (stripped.isEmpty()) {
            return entries;
        }
        if (stripped.charAt(0) == '[' || stripped.charAt(0) == '{') {
            try {
                Object decoded = new JSONTokener(stripped).nextValue();
                entries.addAll(extractJsonItems(decoded, 0));
                return entries;
            } catch (Exception ignored) {
                // not valid whole-document JSON; fall through to lines
            }
        }
        String[] lines = stripped.split("\\r?\\n");
        for (String line : lines) {
            int hash = line.indexOf('#');
            if (hash >= 0) {
                line = line.substring(0, hash);
            }
            line = line.trim();
            if (line.isEmpty()) {
                continue;
            }
            if (line.startsWith("{")) {
                try {
                    Object decoded = new JSONTokener(line).nextValue();
                    entries.addAll(extractJsonItems(decoded, 0));
                    continue;
                } catch (Exception ignored) {
                    // treat as plain text
                }
            }
            Matcher m = IPV4_RE.matcher(line);
            boolean found = false;
            while (m.find()) {
                entries.add(m.group());
                found = true;
            }
            if (!found) {
                entries.add(line);
            }
        }
        return entries;
    }

    public static ParseStats parseInto(String text, int defaultPort, boolean excludeCloudflare,
                                       List<TargetPool.Target> targets, ParseStats stats, int maxItems) {
        Map<String, Boolean> seen = new LinkedHashMap<>();
        for (String rawEntry : entriesFromText(text)) {
            stats.raw++;
            String raw = rawEntry == null ? "" : rawEntry.trim();
            if (raw.length() >= 2 && (raw.startsWith("\"") && raw.endsWith("\"") || raw.startsWith("'") && raw.endsWith("'"))) {
                raw = raw.substring(1, raw.length() - 1);
            }
            if (raw.isEmpty()) {
                stats.excludedInvalid++;
                continue;
            }
            String endpointText = raw;
            if (endpointText.contains("://")) {
                endpointText = endpointText.substring(endpointText.indexOf("://") + 3);
                int slash = endpointText.indexOf('/');
                if (slash >= 0) {
                    endpointText = endpointText.substring(0, slash);
                }
            }
            String ep = Config.normEndpoint(endpointText, defaultPort);
            if (ep == null) {
                Matcher m = IPV4_RE.matcher(raw);
                if (!m.find()) {
                    stats.excludedInvalid++;
                    continue;
                }
                ep = Config.normEndpoint(m.group(), defaultPort);
                if (ep == null) {
                    stats.excludedInvalid++;
                    continue;
                }
            }
            String[] parts = ep.split(":", 2);
            String ip = parts[0];
            int port = Integer.parseInt(parts[1]);
            if (!Config.isPublicIpv4(ip)) {
                stats.excludedPrivate++;
                continue;
            }
            if (excludeCloudflare && Config.isCloudflareIp(ip)) {
                stats.excludedCloudflare++;
                continue;
            }
            if (seen.containsKey(ep)) {
                stats.duplicates++;
                continue;
            }
            seen.put(ep, Boolean.TRUE);
            targets.add(new TargetPool.Target(ip, port));
            stats.valid++;
            if (maxItems > 0 && targets.size() >= maxItems) {
                break;
            }
        }
        return stats;
    }

    public static List<TargetPool.Target> parseEntries(String text, int defaultPort,
                                                       boolean excludeCloudflare, ParseStats stats,
                                                       int maxItems) {
        List<TargetPool.Target> out = new ArrayList<>();
        parseInto(text, defaultPort, excludeCloudflare, out, stats, maxItems);
        return out;
    }

    // ------------------------------------------------------------------ update
    public static UpdateReport runUpdate(Config cfg, TargetPool pool,
                                         List<String> sources, Boolean verify,
                                         Integer maxTargets, Double timeout,
                                         boolean save, Progress progress) {
        long started = System.nanoTime();
        UpdateReport report = new UpdateReport();

        List<String> srcs = new ArrayList<>();
        List<String> input = sources != null ? sources : cfg.UPDATE_SOURCES;
        if (input != null) {
            for (String s : input) {
                String norm = normalizeSourceUrl(s);
                if (!norm.isEmpty() && !srcs.contains(norm)) {
                    srcs.add(norm);
                }
            }
        }
        boolean doVerify = verify != null ? verify : cfg.UPDATE_VERIFY;
        int limit = Math.max(1, Math.min(64, maxTargets != null ? maxTargets : cfg.UPDATE_MAX));
        double fetchTimeout = timeout != null ? timeout : cfg.UPDATE_TIMEOUT;
        report.verified = doVerify;

        if (srcs.isEmpty()) {
            report.errors.add("no UPDATE_SOURCES configured");
            report.elapsed = secondsSince(started);
            return report;
        }
        say(progress, "Fetching " + srcs.size() + " source(s)...");
        List<TargetPool.Target> combined = new ArrayList<>();
        Map<String, Boolean> seen = new LinkedHashMap<>();
        for (String source : srcs) {
            Fetch fetch = readSourceText(source, fetchTimeout);
            report.sources.add(fetch.result);
            if (!fetch.result.ok || fetch.text == null) {
                say(progress, "  [fail] " + source + " -> " + fetch.result.error);
                report.errors.add(source + ": " + fetch.result.error);
                continue;
            }
            List<TargetPool.Target> parsed = new ArrayList<>();
            ParseStats stats = parseInto(fetch.text, cfg.TARGET_PORT, cfg.EXCLUDE_CLOUDFLARE, parsed, report.stats, 5000);
            int added = 0;
            for (TargetPool.Target t : parsed) {
                if (!seen.containsKey(t.key())) {
                    seen.put(t.key(), Boolean.TRUE);
                    combined.add(t);
                    added++;
                }
            }
            say(progress, "  [ok]   " + source + " -> " + fetch.result.bytes + " B, " + added + " new"
                    + " (cf-filtered " + stats.excludedCloudflare + ", invalid "
                    + (stats.excludedInvalid + stats.excludedPrivate) + ")");
        }

        report.candidates = combined.size();
        if (combined.isEmpty()) {
            report.errors.add("no usable non-Cloudflare IPv4 targets found in the sources");
            report.elapsed = secondsSince(started);
            return report;
        }

        List<TargetPool.Target> fin = new ArrayList<>();
        if (doVerify) {
            say(progress, "Probing " + combined.size() + " candidate(s) (timeout " + cfg.PROBE_TIMEOUT + "s)...");
            int workers = Math.max(1, Math.min(16, combined.size()));
            ExecutorService exec = Executors.newFixedThreadPool(workers, r -> {
                Thread t = new Thread(r, "sb-upd-probe");
                t.setDaemon(true);
                return t;
            });
            List<Future<TargetPool.ProbeResult>> futures = new ArrayList<>();
            try {
                for (TargetPool.Target t : combined) {
                    futures.add(exec.submit(() -> TargetPool.timedProbe(t.ip, t.port, cfg.PROBE_TIMEOUT)));
                }
                for (int i = 0; i < combined.size(); i++) {
                    try {
                        TargetPool.ProbeResult r = futures.get(i).get();
                        if (r.ok && r.latencyMs != null) {
                            report.latencies.put(combined.get(i).key(), r.latencyMs);
                        }
                    } catch (Exception ignored) {
                        // treated as dead
                    }
                }
            } finally {
                exec.shutdownNow();
            }
            List<TargetPool.Target> alive = new ArrayList<>();
            for (TargetPool.Target t : combined) {
                if (report.latencies.containsKey(t.key())) {
                    alive.add(t);
                }
            }
            Collections.sort(alive, (a, b) -> Double.compare(report.latencies.get(a.key()), report.latencies.get(b.key())));
            report.alive = alive.size();
            fin.addAll(alive.subList(0, Math.min(limit, alive.size())));
            say(progress, "  alive: " + alive.size() + "/" + combined.size() + " -> keeping " + fin.size());
            if (fin.isEmpty()) {
                report.errors.add("none of the fetched IPs answered TCP; existing list kept");
                report.elapsed = secondsSince(started);
                return report;
            }
        } else {
            fin.addAll(combined.subList(0, Math.min(limit, combined.size())));
            say(progress, "  skipping probe (fast mode) -> keeping first " + fin.size());
        }

        report.targets = fin;
        report.ok = true;

        if (save) {
            List<String> keys = new ArrayList<>();
            for (TargetPool.Target t : fin) {
                keys.add(t.key());
            }
            cfg.TARGET_IPS = keys;
            cfg.TARGET_IP = fin.get(0).ip;
            cfg.TARGET_PORT = fin.get(0).port;
            cfg.LAST_UPDATE = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
            cfg.save();
            report.saved = true;
            if (pool != null) {
                pool.setTargets(fin);
                for (TargetPool.Target t : fin) {
                    Double ms = report.latencies.get(t.key());
                    if (ms != null) {
                        pool.applyProbe(t, true, ms);
                    }
                }
            }
        }
        report.elapsed = secondsSince(started);
        LogBus.ok("update: saved " + fin.size() + " target(s) from " + report.sourcesOk() + "/"
                + report.sources.size() + " source(s) in " + String.format(Locale.US, "%.1f", report.elapsed) + "s");
        return report;
    }

    public static UpdateReport maybeAutoUpdate(Config cfg, TargetPool pool, Progress progress) {
        if (!cfg.AUTO_UPDATE_ON_START || cfg.UPDATE_SOURCES == null || cfg.UPDATE_SOURCES.isEmpty()) {
            return null;
        }
        double age = cfg.updateAgeHours();
        if (age >= 0 && cfg.UPDATE_MAX_AGE_HOURS > 0 && age < cfg.UPDATE_MAX_AGE_HOURS) {
            return null;
        }
        return runUpdate(cfg, pool, null, null, null, null, true, progress);
    }

    private static void say(Progress progress, String message) {
        if (progress != null) {
            try {
                progress.onProgress(message);
            } catch (RuntimeException ignored) {
                // progress callbacks must not break an update
            }
        }
    }

    private static double secondsSince(long startedNanos) {
        return (System.nanoTime() - startedNanos) / 1_000_000_000.0;
    }
}
