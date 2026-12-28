package com.mado3ein.snibypass;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Configuration for SNiBypass-Android. Pure Java (org.json only) so the same
 * class is shared by the app and the desktop JVM unit tests.
 */
public class Config {

    public static final String APP_NAME = "SNiBypass";
    public static final String EDITION = "Android MaxPower";
    public static final String VERSION = "2.0.0";
    public static final String AUTHOR = "@DevMado3ein";
    public static final String AUTHOR_URL = "https://t.me/DevMado3ein";
    public static final String CREATOR = "@iMoh4mm4d";
    public static final String CREATOR_URL = "https://t.me/iMoh4mm4d";
    public static final String REPO_URL = "https://github.com/mado3ein/SNiBypass-Android";

    public static final String[] METHODS = {"shard", "shard-max", "off"};

    /** Cloudflare's published IPv4 ranges (https://www.cloudflare.com/ips-v4). */
    public static final String[] CLOUDFLARE_V4 = {
            "173.245.48.0/20",
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "141.101.64.0/18",
            "108.162.192.0/18",
            "190.93.240.0/20",
            "188.114.96.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
            "162.158.0.0/15",
            "104.16.0.0/13",
            "104.24.0.0/14",
            "172.64.0.0/13",
            "131.0.72.0/22",
    };

    /** Fixed profile used by the "shard-max" method (not editable in Settings). */
    public static final int SHARD_MAX_CHUNK_MIN = 1;
    public static final int SHARD_MAX_CHUNK_MAX = 2;
    public static final double SHARD_MAX_DELAY_MIN_MS = 4.0;
    public static final double SHARD_MAX_DELAY_MAX_MS = 15.0;

    public static final String[] DEFAULT_TARGET_IPS = {
            "185.207.197.240:443",
            "109.176.239.73:443",
            "109.176.239.74:443",
            "194.87.44.122:443",
            "83.217.195.7:443",
    };

    public static final String[] DEFAULT_UPDATE_SOURCES = {
            "https://raw.githubusercontent.com/mado3ein/SNiBypass/main/ips.txt",
    };

    /** Tuned low-latency, battery-friendly profile. */
    public static final Map<String, Object> OPTIMAL_SETTINGS = new LinkedHashMap<>();

    static {
        OPTIMAL_SETTINGS.put("SHARD_CHUNK_MIN", 3);
        OPTIMAL_SETTINGS.put("SHARD_CHUNK_MAX", 8);
        OPTIMAL_SETTINGS.put("SHARD_DELAY_MIN_MS", 2.0);
        OPTIMAL_SETTINGS.put("SHARD_DELAY_MAX_MS", 8.0);
        OPTIMAL_SETTINGS.put("CONNECT_TIMEOUT", 4.0);
        OPTIMAL_SETTINGS.put("CONNECT_RETRIES", 3);
        OPTIMAL_SETTINGS.put("PROBE_TIMEOUT", 2.5);
        OPTIMAL_SETTINGS.put("HEALTH_INTERVAL", 60);
        OPTIMAL_SETTINGS.put("COOLDOWN_SECONDS", 45);
        OPTIMAL_SETTINGS.put("MAX_CONNECTIONS", 256);
        OPTIMAL_SETTINGS.put("IDLE_TIMEOUT", 0);
        OPTIMAL_SETTINGS.put("EXCLUDE_CLOUDFLARE", true);
        OPTIMAL_SETTINGS.put("UPDATE_VERIFY", true);
        OPTIMAL_SETTINGS.put("UPDATE_MAX", 12);
        OPTIMAL_SETTINGS.put("UPDATE_TIMEOUT", 10.0);
        OPTIMAL_SETTINGS.put("AUTO_UPDATE_ON_START", true);
        OPTIMAL_SETTINGS.put("UPDATE_MAX_AGE_HOURS", 6.0);
        OPTIMAL_SETTINGS.put("LOG_LEVEL", "info");
        OPTIMAL_SETTINGS.put("KEEP_CPU_AWAKE", true);
    }

    public String LISTEN_HOST = "127.0.0.1";
    public int LISTEN_PORT = 40443;
    public int TARGET_PORT = 443;
    public String TARGET_IP = DEFAULT_TARGET_IPS[0];
    public List<String> TARGET_IPS = new ArrayList<>(Arrays.asList(DEFAULT_TARGET_IPS));
    public String METHOD = "shard";
    public int SHARD_CHUNK_MIN = 3;
    public int SHARD_CHUNK_MAX = 8;
    public double SHARD_DELAY_MIN_MS = 2.0;
    public double SHARD_DELAY_MAX_MS = 8.0;
    public double CONNECT_TIMEOUT = 4.0;
    public int CONNECT_RETRIES = 3;
    public double PROBE_TIMEOUT = 2.5;
    public int HEALTH_INTERVAL = 60;
    public int COOLDOWN_SECONDS = 45;
    public int MAX_CONNECTIONS = 256;
    public int IDLE_TIMEOUT = 0;
    public boolean EXCLUDE_CLOUDFLARE = true;
    public List<String> UPDATE_SOURCES = new ArrayList<>(Arrays.asList(DEFAULT_UPDATE_SOURCES));
    public boolean UPDATE_VERIFY = true;
    public int UPDATE_MAX = 12;
    public double UPDATE_TIMEOUT = 10.0;
    public boolean AUTO_UPDATE_ON_START = true;
    public double UPDATE_MAX_AGE_HOURS = 6.0;
    public String LAST_UPDATE = "";
    public String LOG_LEVEL = "info";
    public String LOG_FILE = "";
    public boolean QUIET = false;
    public boolean UNICODE_UI = true;
    public boolean KEEP_CPU_AWAKE = true;

    // MaxPower v2 extensions (defaults preserve backward compatibility for JVM tests)
    public boolean VPN_DIRECT_MODE = false;
    public int CIADPI_PORT = 40444;
    public String CIADPI_PRESET = "auto-iran";
    public String CIADPI_ARGS = "";
    public String FAKE_SNI = "aparat.com";
    public boolean TLS_RECORD_SPLIT = true;

    private transient File path;

    public Config() {
        normalize();
    }

    public Config(JSONObject json, File path) {
        this.path = path;
        applyJson(json);
        normalize();
    }

    public File getPath() {
        return path;
    }

    public void setPath(File file) {
        this.path = file;
    }

    // ------------------------------------------------------------------ load / save
    public static Config load(File file) {
        Config cfg = new Config();
        cfg.path = file;
        if (file != null && file.isFile()) {
            try {
                byte[] data = new byte[(int) file.length()];
                int offset = 0;
                try (FileInputStream in = new FileInputStream(file)) {
                    while (offset < data.length) {
                        int n = in.read(data, offset, data.length - offset);
                        if (n < 0) {
                            break;
                        }
                        offset += n;
                    }
                }
                String text = new String(data, 0, offset, StandardCharsets.UTF_8);
                if (text.startsWith("\uFEFF")) {
                    text = text.substring(1);
                }
                JSONObject json = new JSONObject(text);
                cfg.applyJson(json);
            } catch (Exception e) {
                LogBus.warn("config: falling back to defaults (" + e.getClass().getSimpleName() + ")");
            }
        }
        cfg.normalize();
        LogBus.setMinLevel(cfg.LOG_LEVEL);
        return cfg;
    }

    public Config copy() {
        return new Config(toJson(), null);
    }

    private void applyJson(JSONObject o) {
        LISTEN_HOST = str(o, "LISTEN_HOST", LISTEN_HOST);
        LISTEN_PORT = integer(o, "LISTEN_PORT", LISTEN_PORT);
        TARGET_PORT = integer(o, "TARGET_PORT", TARGET_PORT);
        boolean hasTargetList = o.has("TARGET_IPS") && !o.isNull("TARGET_IPS");
        TARGET_IP = str(o, "TARGET_IP", hasTargetList ? "" : TARGET_IP);
        TARGET_IPS = list(o, "TARGET_IPS", TARGET_IPS);
        METHOD = str(o, "METHOD", METHOD);
        SHARD_CHUNK_MIN = integer(o, "SHARD_CHUNK_MIN", SHARD_CHUNK_MIN);
        SHARD_CHUNK_MAX = integer(o, "SHARD_CHUNK_MAX", SHARD_CHUNK_MAX);
        SHARD_DELAY_MIN_MS = num(o, "SHARD_DELAY_MIN_MS", SHARD_DELAY_MIN_MS);
        SHARD_DELAY_MAX_MS = num(o, "SHARD_DELAY_MAX_MS", SHARD_DELAY_MAX_MS);
        CONNECT_TIMEOUT = num(o, "CONNECT_TIMEOUT", CONNECT_TIMEOUT);
        CONNECT_RETRIES = integer(o, "CONNECT_RETRIES", CONNECT_RETRIES);
        PROBE_TIMEOUT = num(o, "PROBE_TIMEOUT", PROBE_TIMEOUT);
        HEALTH_INTERVAL = integer(o, "HEALTH_INTERVAL", HEALTH_INTERVAL);
        COOLDOWN_SECONDS = integer(o, "COOLDOWN_SECONDS", COOLDOWN_SECONDS);
        MAX_CONNECTIONS = integer(o, "MAX_CONNECTIONS", MAX_CONNECTIONS);
        IDLE_TIMEOUT = integer(o, "IDLE_TIMEOUT", IDLE_TIMEOUT);
        EXCLUDE_CLOUDFLARE = bool(o, "EXCLUDE_CLOUDFLARE", EXCLUDE_CLOUDFLARE);
        UPDATE_SOURCES = list(o, "UPDATE_SOURCES", UPDATE_SOURCES);
        UPDATE_VERIFY = bool(o, "UPDATE_VERIFY", UPDATE_VERIFY);
        UPDATE_MAX = integer(o, "UPDATE_MAX", UPDATE_MAX);
        UPDATE_TIMEOUT = num(o, "UPDATE_TIMEOUT", UPDATE_TIMEOUT);
        AUTO_UPDATE_ON_START = bool(o, "AUTO_UPDATE_ON_START", AUTO_UPDATE_ON_START);
        UPDATE_MAX_AGE_HOURS = num(o, "UPDATE_MAX_AGE_HOURS", UPDATE_MAX_AGE_HOURS);
        LAST_UPDATE = str(o, "LAST_UPDATE", LAST_UPDATE);
        LOG_LEVEL = str(o, "LOG_LEVEL", LOG_LEVEL);
        LOG_FILE = str(o, "LOG_FILE", LOG_FILE);
        QUIET = bool(o, "QUIET", QUIET);
        UNICODE_UI = bool(o, "UNICODE_UI", UNICODE_UI);
        KEEP_CPU_AWAKE = bool(o, "KEEP_CPU_AWAKE", KEEP_CPU_AWAKE);

        VPN_DIRECT_MODE = bool(o, "VPN_DIRECT_MODE", VPN_DIRECT_MODE);
        CIADPI_PORT = integer(o, "CIADPI_PORT", CIADPI_PORT);
        CIADPI_PRESET = str(o, "CIADPI_PRESET", CIADPI_PRESET);
        CIADPI_ARGS = str(o, "CIADPI_ARGS", CIADPI_ARGS);
        FAKE_SNI = str(o, "FAKE_SNI", FAKE_SNI);
        TLS_RECORD_SPLIT = bool(o, "TLS_RECORD_SPLIT", TLS_RECORD_SPLIT);
    }

    public JSONObject toJson() {
        normalize();
        JSONObject o = new JSONObject();
        try {
            o.put("LISTEN_HOST", LISTEN_HOST);
            o.put("LISTEN_PORT", LISTEN_PORT);
            o.put("TARGET_PORT", TARGET_PORT);
            o.put("TARGET_IP", TARGET_IP);
            o.put("TARGET_IPS", new JSONArray(TARGET_IPS));
            o.put("METHOD", METHOD);
            o.put("SHARD_CHUNK_MIN", SHARD_CHUNK_MIN);
            o.put("SHARD_CHUNK_MAX", SHARD_CHUNK_MAX);
            o.put("SHARD_DELAY_MIN_MS", SHARD_DELAY_MIN_MS);
            o.put("SHARD_DELAY_MAX_MS", SHARD_DELAY_MAX_MS);
            o.put("CONNECT_TIMEOUT", CONNECT_TIMEOUT);
            o.put("CONNECT_RETRIES", CONNECT_RETRIES);
            o.put("PROBE_TIMEOUT", PROBE_TIMEOUT);
            o.put("HEALTH_INTERVAL", HEALTH_INTERVAL);
            o.put("COOLDOWN_SECONDS", COOLDOWN_SECONDS);
            o.put("MAX_CONNECTIONS", MAX_CONNECTIONS);
            o.put("IDLE_TIMEOUT", IDLE_TIMEOUT);
            o.put("EXCLUDE_CLOUDFLARE", EXCLUDE_CLOUDFLARE);
            o.put("UPDATE_SOURCES", new JSONArray(UPDATE_SOURCES));
            o.put("UPDATE_VERIFY", UPDATE_VERIFY);
            o.put("UPDATE_MAX", UPDATE_MAX);
            o.put("UPDATE_TIMEOUT", UPDATE_TIMEOUT);
            o.put("AUTO_UPDATE_ON_START", AUTO_UPDATE_ON_START);
            o.put("UPDATE_MAX_AGE_HOURS", UPDATE_MAX_AGE_HOURS);
            o.put("LAST_UPDATE", LAST_UPDATE);
            o.put("LOG_LEVEL", LOG_LEVEL);
            o.put("LOG_FILE", LOG_FILE);
            o.put("QUIET", QUIET);
            o.put("UNICODE_UI", UNICODE_UI);
            o.put("KEEP_CPU_AWAKE", KEEP_CPU_AWAKE);

            o.put("VPN_DIRECT_MODE", VPN_DIRECT_MODE);
            o.put("CIADPI_PORT", CIADPI_PORT);
            o.put("CIADPI_PRESET", CIADPI_PRESET);
            o.put("CIADPI_ARGS", CIADPI_ARGS);
            o.put("FAKE_SNI", FAKE_SNI);
            o.put("TLS_RECORD_SPLIT", TLS_RECORD_SPLIT);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return o;
    }

    public synchronized void save() {
        save(path);
    }

    public synchronized void save(File target) {
        File file = target != null ? target : path;
        if (file == null) {
            return;
        }
        File parent = file.getParentFile();
        if (parent != null && !parent.exists()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }
        File tmp = new File(file.getParentFile(), file.getName() + ".tmp");
        byte[] bytes;
        try {
            bytes = (toJson().toString(2) + "\n").getBytes(StandardCharsets.UTF_8);
        } catch (Exception e) {
            LogBus.error("config: cannot encode " + file + ": " + e.getMessage());
            return;
        }
        try (FileOutputStream out = new FileOutputStream(tmp)) {
            out.write(bytes);
            out.getFD().sync();
        } catch (IOException e) {
            LogBus.error("config: cannot write " + file + ": " + e.getMessage());
            return;
        }
        if (!tmp.renameTo(file)) {
            //noinspection ResultOfMethodCallIgnored
            file.delete();
            if (!tmp.renameTo(file)) {
                LogBus.error("config: cannot replace " + file);
            }
        }
    }

    // ------------------------------------------------------------------ normalise
    public synchronized void normalize() {
        LISTEN_HOST = blank(LISTEN_HOST) ? "127.0.0.1" : LISTEN_HOST.trim();
        LISTEN_PORT = clamp(LISTEN_PORT, 0, 65535);
        TARGET_PORT = clamp(TARGET_PORT, 1, 65535);
        CIADPI_PORT = clamp(CIADPI_PORT, 1024, 65535);
        CIADPI_PRESET = blank(CIADPI_PRESET) ? "auto-iran" : CIADPI_PRESET.trim();
        CIADPI_ARGS = CIADPI_ARGS == null ? "" : CIADPI_ARGS.trim();
        FAKE_SNI = blank(FAKE_SNI) ? "aparat.com" : FAKE_SNI.trim();

        List<String> targets = new ArrayList<>();
        for (String item : TARGET_IPS == null ? new ArrayList<String>() : TARGET_IPS) {
            String ep = normEndpoint(item, TARGET_PORT);
            if (ep != null && !targets.contains(ep)) {
                targets.add(ep);
            }
        }
        String primary = normEndpoint(TARGET_IP, TARGET_PORT);
        if (primary != null) {
            String primaryIp = primary.split(":", 2)[0];
            boolean present = false;
            for (String t : targets) {
                if (t.split(":", 2)[0].equals(primaryIp)) {
                    present = true;
                    break;
                }
            }
            if (!present) {
                targets.add(0, primary);
            }
        }
        if (targets.isEmpty()) {
            targets.add(DEFAULT_TARGET_IPS[0].substring(0, DEFAULT_TARGET_IPS[0].lastIndexOf(':')) + ":" + TARGET_PORT);
        }
        TARGET_IPS = targets;
        TARGET_IP = targets.get(0).split(":", 2)[0];

        String method = METHOD == null ? "shard" : METHOD.trim().toLowerCase(Locale.US);
        boolean known = false;
        for (String m : METHODS) {
            if (m.equals(method)) {
                known = true;
                break;
            }
        }
        METHOD = known ? method : "shard";

        SHARD_CHUNK_MIN = clamp(SHARD_CHUNK_MIN, 1, 64);
        SHARD_CHUNK_MAX = clamp(SHARD_CHUNK_MAX, 1, 64);
        if (SHARD_CHUNK_MAX < SHARD_CHUNK_MIN) {
            SHARD_CHUNK_MAX = SHARD_CHUNK_MIN;
        }
        SHARD_DELAY_MIN_MS = clamp(SHARD_DELAY_MIN_MS, 0.0, 200.0);
        SHARD_DELAY_MAX_MS = clamp(SHARD_DELAY_MAX_MS, 0.0, 200.0);
        if (SHARD_DELAY_MAX_MS < SHARD_DELAY_MIN_MS) {
            SHARD_DELAY_MAX_MS = SHARD_DELAY_MIN_MS;
        }

        CONNECT_TIMEOUT = clamp(CONNECT_TIMEOUT, 0.5, 60.0);
        CONNECT_RETRIES = clamp(CONNECT_RETRIES, 1, 10);
        PROBE_TIMEOUT = clamp(PROBE_TIMEOUT, 0.3, 15.0);
        HEALTH_INTERVAL = clamp(HEALTH_INTERVAL, 0, 3600);
        COOLDOWN_SECONDS = clamp(COOLDOWN_SECONDS, 0, 3600);
        MAX_CONNECTIONS = clamp(MAX_CONNECTIONS, 8, 4096);
        IDLE_TIMEOUT = clamp(IDLE_TIMEOUT, 0, 86400);

        List<String> sources = new ArrayList<>();
        if (UPDATE_SOURCES != null) {
            for (String item : UPDATE_SOURCES) {
                String text = item == null ? "" : item.trim();
                if (!text.isEmpty() && !sources.contains(text)) {
                    sources.add(text);
                }
            }
        }
        UPDATE_SOURCES = sources;
        UPDATE_MAX = clamp(UPDATE_MAX, 1, 64);
        UPDATE_TIMEOUT = clamp(UPDATE_TIMEOUT, 2.0, 60.0);
        UPDATE_MAX_AGE_HOURS = clamp(UPDATE_MAX_AGE_HOURS, 0.0, 720.0);
        LAST_UPDATE = LAST_UPDATE == null ? "" : LAST_UPDATE;
        if (!Arrays.asList("debug", "info", "warn", "error").contains(LOG_LEVEL)) {
            LOG_LEVEL = "info";
        }
        LOG_FILE = LOG_FILE == null ? "" : LOG_FILE.trim();
    }

    // ------------------------------------------------------------------ helpers
    public double[] shardProfile(String method) {
        String m = (method == null ? METHOD : method).toLowerCase(Locale.US);
        if ("shard-max".equals(m)) {
            return new double[]{SHARD_MAX_CHUNK_MIN, SHARD_MAX_CHUNK_MAX,
                    SHARD_MAX_DELAY_MIN_MS, SHARD_MAX_DELAY_MAX_MS};
        }
        return new double[]{SHARD_CHUNK_MIN, SHARD_CHUNK_MAX, SHARD_DELAY_MIN_MS, SHARD_DELAY_MAX_MS};
    }

    public double updateAgeHours() {
        String text = LAST_UPDATE == null ? "" : LAST_UPDATE.trim();
        if (text.isEmpty()) {
            return -1.0;
        }
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US);
        fmt.setLenient(true);
        try {
            Date date = fmt.parse(text.length() >= 19 ? text.substring(0, 19) : text);
            if (date == null) {
                return -1.0;
            }
            return Math.max(0.0, (System.currentTimeMillis() - date.getTime()) / 3_600_000.0);
        } catch (Exception e) {
            return -1.0;
        }
    }

    public Map<String, Object> optimalDiffs() {
        normalize();
        Map<String, Object> diffs = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : OPTIMAL_SETTINGS.entrySet()) {
            Object current = getSetting(e.getKey());
            if (!valuesEqual(current, e.getValue())) {
                diffs.put(e.getKey(), current);
            }
        }
        return diffs;
    }

    public List<String> applyOptimal() {
        List<String> changed = new ArrayList<>();
        for (Map.Entry<String, Object> e : OPTIMAL_SETTINGS.entrySet()) {
            Object before = getSetting(e.getKey());
            if (!valuesEqual(before, e.getValue())) {
                setSetting(e.getKey(), e.getValue());
                changed.add(e.getKey());
            }
        }
        normalize();
        return changed;
    }

    public Object getSetting(String key) {
        switch (key) {
            case "SHARD_CHUNK_MIN": return SHARD_CHUNK_MIN;
            case "SHARD_CHUNK_MAX": return SHARD_CHUNK_MAX;
            case "SHARD_DELAY_MIN_MS": return SHARD_DELAY_MIN_MS;
            case "SHARD_DELAY_MAX_MS": return SHARD_DELAY_MAX_MS;
            case "CONNECT_TIMEOUT": return CONNECT_TIMEOUT;
            case "CONNECT_RETRIES": return CONNECT_RETRIES;
            case "PROBE_TIMEOUT": return PROBE_TIMEOUT;
            case "HEALTH_INTERVAL": return HEALTH_INTERVAL;
            case "COOLDOWN_SECONDS": return COOLDOWN_SECONDS;
            case "MAX_CONNECTIONS": return MAX_CONNECTIONS;
            case "IDLE_TIMEOUT": return IDLE_TIMEOUT;
            case "EXCLUDE_CLOUDFLARE": return EXCLUDE_CLOUDFLARE;
            case "UPDATE_VERIFY": return UPDATE_VERIFY;
            case "UPDATE_MAX": return UPDATE_MAX;
            case "UPDATE_TIMEOUT": return UPDATE_TIMEOUT;
            case "AUTO_UPDATE_ON_START": return AUTO_UPDATE_ON_START;
            case "UPDATE_MAX_AGE_HOURS": return UPDATE_MAX_AGE_HOURS;
            case "LOG_LEVEL": return LOG_LEVEL;
            case "KEEP_CPU_AWAKE": return KEEP_CPU_AWAKE;
            default: return null;
        }
    }

    public void setSetting(String key, Object value) {
        switch (key) {
            case "SHARD_CHUNK_MIN": SHARD_CHUNK_MIN = toInt(value, SHARD_CHUNK_MIN); break;
            case "SHARD_CHUNK_MAX": SHARD_CHUNK_MAX = toInt(value, SHARD_CHUNK_MAX); break;
            case "SHARD_DELAY_MIN_MS": SHARD_DELAY_MIN_MS = toDouble(value, SHARD_DELAY_MIN_MS); break;
            case "SHARD_DELAY_MAX_MS": SHARD_DELAY_MAX_MS = toDouble(value, SHARD_DELAY_MAX_MS); break;
            case "CONNECT_TIMEOUT": CONNECT_TIMEOUT = toDouble(value, CONNECT_TIMEOUT); break;
            case "CONNECT_RETRIES": CONNECT_RETRIES = toInt(value, CONNECT_RETRIES); break;
            case "PROBE_TIMEOUT": PROBE_TIMEOUT = toDouble(value, PROBE_TIMEOUT); break;
            case "HEALTH_INTERVAL": HEALTH_INTERVAL = toInt(value, HEALTH_INTERVAL); break;
            case "COOLDOWN_SECONDS": COOLDOWN_SECONDS = toInt(value, COOLDOWN_SECONDS); break;
            case "MAX_CONNECTIONS": MAX_CONNECTIONS = toInt(value, MAX_CONNECTIONS); break;
            case "IDLE_TIMEOUT": IDLE_TIMEOUT = toInt(value, IDLE_TIMEOUT); break;
            case "EXCLUDE_CLOUDFLARE": EXCLUDE_CLOUDFLARE = Boolean.TRUE.equals(value); break;
            case "UPDATE_VERIFY": UPDATE_VERIFY = Boolean.TRUE.equals(value); break;
            case "UPDATE_MAX": UPDATE_MAX = toInt(value, UPDATE_MAX); break;
            case "UPDATE_TIMEOUT": UPDATE_TIMEOUT = toDouble(value, UPDATE_TIMEOUT); break;
            case "AUTO_UPDATE_ON_START": AUTO_UPDATE_ON_START = Boolean.TRUE.equals(value); break;
            case "UPDATE_MAX_AGE_HOURS": UPDATE_MAX_AGE_HOURS = toDouble(value, UPDATE_MAX_AGE_HOURS); break;
            case "LOG_LEVEL": LOG_LEVEL = String.valueOf(value); break;
            case "KEEP_CPU_AWAKE": KEEP_CPU_AWAKE = Boolean.TRUE.equals(value); break;
            default: break;
        }
    }

    private static boolean valuesEqual(Object a, Object b) {
        if (a instanceof Number && b instanceof Number) {
            return ((Number) a).doubleValue() == ((Number) b).doubleValue();
        }
        return a == null ? b == null : a.equals(b);
    }

    private static boolean blank(String s) {
        return s == null || s.trim().isEmpty();
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private static double clamp(double v, double lo, double hi) {
        if (Double.isNaN(v)) {
            return lo;
        }
        return Math.max(lo, Math.min(hi, v));
    }

    private static int toInt(Object v, int fallback) {
        if (v instanceof Number) {
            return ((Number) v).intValue();
        }
        try {
            return (int) Double.parseDouble(String.valueOf(v));
        } catch (Exception e) {
            return fallback;
        }
    }

    private static double toDouble(Object v, double fallback) {
        if (v instanceof Number) {
            return ((Number) v).doubleValue();
        }
        try {
            return Double.parseDouble(String.valueOf(v));
        } catch (Exception e) {
            return fallback;
        }
    }

    private static String str(JSONObject o, String key, String fallback) {
        if (!o.has(key) || o.isNull(key)) {
            return fallback;
        }
        return String.valueOf(o.opt(key));
    }

    private static int integer(JSONObject o, String key, int fallback) {
        if (!o.has(key) || o.isNull(key)) {
            return fallback;
        }
        return toInt(o.opt(key), fallback);
    }

    private static double num(JSONObject o, String key, double fallback) {
        if (!o.has(key) || o.isNull(key)) {
            return fallback;
        }
        return toDouble(o.opt(key), fallback);
    }

    private static boolean bool(JSONObject o, String key, boolean fallback) {
        if (!o.has(key) || o.isNull(key)) {
            return fallback;
        }
        Object v = o.opt(key);
        if (v instanceof Boolean) {
            return (Boolean) v;
        }
        String t = String.valueOf(v).trim().toLowerCase(Locale.US);
        if (t.equals("1") || t.equals("true") || t.equals("yes") || t.equals("on") || t.equals("y")) {
            return true;
        }
        if (t.equals("0") || t.equals("false") || t.equals("no") || t.equals("off") || t.equals("n")) {
            return false;
        }
        return fallback;
    }

    private static List<String> list(JSONObject o, String key, List<String> fallback) {
        if (!o.has(key) || o.isNull(key)) {
            return new ArrayList<>(fallback);
        }
        Object v = o.opt(key);
        List<String> out = new ArrayList<>();
        if (v instanceof JSONArray) {
            JSONArray arr = (JSONArray) v;
            for (int i = 0; i < arr.length(); i++) {
                Object item = arr.opt(i);
                if (item instanceof JSONObject) {
                    JSONObject obj = (JSONObject) item;
                    String pick = null;
                    for (String k : new String[]{"ip", "address", "server", "host", "endpoint"}) {
                        if (obj.has(k) && !obj.isNull(k)) {
                            pick = obj.optString(k);
                            break;
                        }
                    }
                    if (pick != null) {
                        String entry = pick.trim();
                        if (!entry.isEmpty() && !entry.contains(":") && obj.has("port") && !obj.isNull("port")) {
                            int p = toInt(obj.opt("port"), 0);
                            if (p >= 1 && p <= 65535) {
                                entry = entry + ":" + p;
                            }
                        }
                        if (!entry.isEmpty()) {
                            out.add(entry);
                        }
                    }
                } else if (item != null && item != JSONObject.NULL) {
                    out.add(String.valueOf(item));
                }
            }
        } else if (v instanceof String) {
            for (String part : String.valueOf(v).split("[\\r\\n,;]+")) {
                if (!part.trim().isEmpty()) {
                    out.add(part.trim());
                }
            }
        }
        return out;
    }

    public static String normEndpoint(String value, int defaultPort) {
        if (value == null) {
            return null;
        }
        String text = value.trim();
        if (text.startsWith("\"") || text.startsWith("'")) {
            text = text.substring(1);
        }
        if (text.endsWith("\"") || text.endsWith("'")) {
            text = text.substring(0, text.length() - 1);
        }
        text = text.trim();
        if (text.isEmpty()) {
            return null;
        }
        int hash = text.indexOf('#');
        if (hash >= 0) {
            text = text.substring(0, hash).trim();
        }
        if (text.startsWith("[")) {
            return null;
        }
        String host;
        int port = defaultPort;
        int firstColon = text.indexOf(':');
        if (firstColon >= 0) {
            if (text.indexOf(':', firstColon + 1) >= 0) {
                return null;
            }
            host = text.substring(0, firstColon).trim();
            try {
                port = Integer.parseInt(text.substring(firstColon + 1).trim());
            } catch (NumberFormatException e) {
                return null;
            }
        } else {
            host = text.trim();
        }
        if (parseIpv4(host) == null) {
            return null;
        }
        if (port < 1 || port > 65535) {
            return null;
        }
        return host + ":" + port;
    }

    public static Long parseIpv4(String host) {
        if (host == null) {
            return null;
        }
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        long value = 0;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) {
                return null;
            }
            if (part.length() > 1 && part.charAt(0) == '0') {
                return null;
            }
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') {
                    return null;
                }
            }
            int octet = Integer.parseInt(part);
            if (octet > 255) {
                return null;
            }
            value = (value << 8) | octet;
        }
        return value;
    }

    public static boolean isPublicIpv4(String ip) {
        Long v = parseIpv4(ip);
        if (v == null) {
            return false;
        }
        int a = (int) ((v >> 24) & 0xff);
        int b = (int) ((v >> 16) & 0xff);
        int c = (int) ((v >> 8) & 0xff);
        if (a == 0 || a == 10 || a == 127 || a >= 224) return false;
        if (a == 100 && b >= 64 && b <= 127) return false;
        if (a == 169 && b == 254) return false;
        if (a == 172 && b >= 16 && b <= 31) return false;
        if (a == 192 && b == 168) return false;
        if (a == 192 && b == 0 && (c == 0 || c == 2)) return false;
        if (a == 198 && (b == 18 || b == 19 || b == 51) && (b != 51 || c == 100)) return false;
        if (a == 203 && b == 0 && c == 113) return false;
        return !(a == 255 && b == 255 && c == 255);
    }

    public static boolean isCloudflareIp(String ip) {
        Long v = parseIpv4(ip);
        if (v == null) {
            return false;
        }
        for (String cidr : CLOUDFLARE_V4) {
            String[] parts = cidr.split("/");
            Long base = parseIpv4(parts[0]);
            int prefix = Integer.parseInt(parts[1]);
            if (base == null) {
                continue;
            }
            long mask = prefix == 0 ? 0 : (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
            if ((v & mask) == (base & mask)) {
                return true;
            }
        }
        return false;
    }

    public static String randomHex(int bytes) {
        byte[] data = new byte[bytes];
        new SecureRandom().nextBytes(data);
        StringBuilder sb = new StringBuilder();
        for (byte b : data) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }
}
