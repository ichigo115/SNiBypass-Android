package com.mado3ein.snibypass;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Checks GitHub for a newer app release. It first asks the GitHub Releases API
 * for the latest release, then falls back to {@code version.json} on the
 * {@code main} branch (useful before the first release exists). Pure Java +
 * org.json so the logic runs in the JVM unit tests.
 */
public final class UpdateChecker {

    public static final String RELEASES_PAGE = "https://github.com/mado3ein/SNiBypass-Android/releases/latest";
    public static final String LATEST_RELEASE_API =
            "https://api.github.com/repos/mado3ein/SNiBypass-Android/releases/latest";
    public static final String VERSION_JSON =
            "https://raw.githubusercontent.com/mado3ein/SNiBypass-Android/main/version.json";

    private static final int MAX_BODY_BYTES = 256 * 1024;
    private static final String USER_AGENT = "SNiBypass-Android/" + Config.VERSION;

    public static final class Result {
        public boolean ok;
        public boolean updateAvailable;
        public String currentVersion = "";
        public String latestVersion = "";
        public String releaseUrl = "";
        public String downloadUrl = "";
        public String source = "";
        public String error = "";

        public String line() {
            if (!ok) {
                return "Check failed · " + (error.isEmpty() ? "unknown error" : error);
            }
            if (updateAvailable) {
                return "NEW UPDATE AVAILABLE · v" + latestVersion
                        + " (current v" + currentVersion + ")";
            }
            return "UP TO DATE · you have the latest version (v" + currentVersion + ")";
        }
    }

    private static final class HttpResult {
        final int code;
        final String body;

        HttpResult(int code, String body) {
            this.code = code;
            this.body = body;
        }
    }

    private UpdateChecker() {
    }

    /** Checks the official GitHub repository against the running app version. */
    public static Result check(String currentVersion) {
        return check(currentVersion, LATEST_RELEASE_API, VERSION_JSON, 6.0);
    }

    /** Testable entry point with injectable endpoints. */
    public static Result check(String currentVersion, String releaseApiUrl, String versionJsonUrl,
                               double timeoutSec) {
        Result result = new Result();
        String current = normalizeVersion(currentVersion);
        result.currentVersion = current.isEmpty() ? Config.VERSION : current;
        result.releaseUrl = RELEASES_PAGE;
        result.downloadUrl = RELEASES_PAGE;

        StringBuilder errors = new StringBuilder();
        if (releaseApiUrl != null && !releaseApiUrl.isEmpty()) {
            try {
                HttpResult http = httpGet(releaseApiUrl, timeoutSec, true);
                if (http.code == 200) {
                    return evaluateRelease(result, http.body);
                }
                appendError(errors, "GitHub release: HTTP " + http.code);
            } catch (Exception e) {
                appendError(errors, "GitHub release: " + message(e));
            }
        }
        if (versionJsonUrl != null && !versionJsonUrl.isEmpty()) {
            try {
                HttpResult http = httpGet(versionJsonUrl, timeoutSec, false);
                if (http.code == 200) {
                    return evaluateVersionJson(result, http.body);
                }
                appendError(errors, "version.json: HTTP " + http.code);
            } catch (Exception e) {
                appendError(errors, "version.json: " + message(e));
            }
        }
        result.ok = false;
        result.updateAvailable = false;
        result.error = errors.length() == 0 ? "no update source configured" : errors.toString();
        return result;
    }

    private static Result evaluateRelease(Result result, String body) throws Exception {
        JSONObject obj = new JSONObject(body);
        String version = normalizeVersion(obj.optString("tag_name", ""));
        if (version.isEmpty()) {
            throw new IOException("release has no version tag");
        }
        String html = obj.optString("html_url", "").trim();
        String apk = "";
        JSONArray assets = obj.optJSONArray("assets");
        if (assets != null) {
            for (int i = 0; i < assets.length(); i++) {
                JSONObject asset = assets.optJSONObject(i);
                if (asset == null) {
                    continue;
                }
                String name = asset.optString("name", "").toLowerCase(Locale.US);
                String url = asset.optString("browser_download_url", "").trim();
                if (name.endsWith(".apk") && !url.isEmpty()) {
                    apk = url;
                    if (name.contains("snibypass")) {
                        break;
                    }
                }
            }
        }
        return evaluate(result, version, "github-release",
                html.isEmpty() ? RELEASES_PAGE : html,
                !apk.isEmpty() ? apk : (html.isEmpty() ? RELEASES_PAGE : html));
    }

    private static Result evaluateVersionJson(Result result, String body) throws Exception {
        String text = body == null ? "" : body.trim();
        if (text.isEmpty()) {
            throw new IOException("empty version.json");
        }
        String version;
        String url = "";
        String apk = "";
        if (text.startsWith("{")) {
            JSONObject obj = new JSONObject(text);
            version = normalizeVersion(obj.optString("version", obj.optString("tag_name", "")));
            url = obj.optString("url", "").trim();
            apk = obj.optString("apk", "").trim();
        } else if (text.startsWith("\"")) {
            version = normalizeVersion(new JSONArray("[" + text + "]").optString(0, ""));
        } else {
            String first = text.split("[\\r\\n]", 2)[0].trim();
            version = normalizeVersion(first);
        }
        if (version.isEmpty()) {
            throw new IOException("version.json has no version");
        }
        String page = !url.isEmpty() ? url : (!apk.isEmpty() ? apk : RELEASES_PAGE);
        return evaluate(result, version, "version.json", page,
                !apk.isEmpty() ? apk : (!url.isEmpty() ? url : RELEASES_PAGE));
    }

    private static Result evaluate(Result result, String latest, String source,
                                   String releaseUrl, String downloadUrl) {
        result.ok = true;
        result.latestVersion = latest;
        result.source = source;
        result.releaseUrl = releaseUrl == null || releaseUrl.isEmpty() ? RELEASES_PAGE : releaseUrl;
        result.downloadUrl = downloadUrl == null || downloadUrl.isEmpty() ? result.releaseUrl : downloadUrl;
        result.error = "";
        result.updateAvailable = compareVersions(latest, result.currentVersion) > 0;
        return result;
    }

    private static void appendError(StringBuilder errors, String message) {
        if (errors.length() > 0) {
            errors.append("; ");
        }
        errors.append(message);
    }

    private static String message(Exception e) {
        String msg = e.getMessage();
        return msg == null || msg.isEmpty() ? e.getClass().getSimpleName() : msg;
    }

    /** Strips a leading "v", whitespace and pre-release/build suffixes. */
    public static String normalizeVersion(String version) {
        if (version == null) {
            return "";
        }
        String s = version.trim();
        if (s.startsWith("\"") && s.endsWith("\"") && s.length() >= 2) {
            s = s.substring(1, s.length() - 1).trim();
        }
        if (s.startsWith("v") || s.startsWith("V")) {
            s = s.substring(1).trim();
        }
        int cut = s.length();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '-' || c == '+' || c == ' ' || c == '\t') {
                cut = i;
                break;
            }
        }
        s = s.substring(0, cut);
        if (s.isEmpty() || s.charAt(0) < '0' || s.charAt(0) > '9') {
            return "";
        }
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= '0' && c <= '9') || c == '.') {
                out.append(c);
            } else {
                return "";
            }
        }
        while (out.length() > 0 && out.charAt(out.length() - 1) == '.') {
            out.setLength(out.length() - 1);
        }
        return out.toString();
    }

    /** Numeric dotted-version comparison: 1.0.10 &gt; 1.0.2 &gt; 1.0. */
    public static int compareVersions(String left, String right) {
        int[] a = parts(normalizeVersion(left));
        int[] b = parts(normalizeVersion(right));
        int n = Math.max(a.length, b.length);
        for (int i = 0; i < n; i++) {
            int x = i < a.length ? a[i] : 0;
            int y = i < b.length ? b[i] : 0;
            if (x != y) {
                return x < y ? -1 : 1;
            }
        }
        return 0;
    }

    private static int[] parts(String version) {
        if (version.isEmpty()) {
            return new int[0];
        }
        String[] split = version.split("\\.");
        int[] out = new int[split.length];
        for (int i = 0; i < split.length; i++) {
            try {
                out[i] = Integer.parseInt(split[i]);
            } catch (NumberFormatException e) {
                out[i] = 0;
            }
        }
        return out;
    }

    private static HttpResult httpGet(String source, double timeoutSec, boolean githubApi) throws IOException {
        String current = source;
        int timeout = (int) Math.max(1000, timeoutSec * 1000);
        for (int hop = 0; hop < 5; hop++) {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(current);
                conn = (HttpURLConnection) url.openConnection();
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(timeout);
                conn.setReadTimeout(timeout);
                conn.setRequestMethod("GET");
                conn.setRequestProperty("User-Agent", USER_AGENT);
                conn.setRequestProperty("Cache-Control", "no-cache");
                conn.setRequestProperty("Accept", githubApi
                        ? "application/vnd.github+json" : "application/json, text/plain, */*");
                int code = conn.getResponseCode();
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String location = conn.getHeaderField("Location");
                    if (location == null || location.isEmpty()) {
                        throw new IOException("redirect without Location");
                    }
                    current = new URL(url, location).toString();
                    continue;
                }
                InputStream in = code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream();
                String body = "";
                if (in != null) {
                    try (InputStream stream = in) {
                        body = readLimited(stream);
                    }
                }
                return new HttpResult(code, body);
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }
        throw new IOException("too many redirects");
    }

    private static String readLimited(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        while (out.size() < MAX_BODY_BYTES) {
            int n = in.read(buf, 0, Math.min(buf.length, MAX_BODY_BYTES - out.size()));
            if (n < 0) {
                break;
            }
            out.write(buf, 0, n);
        }
        return out.toString(StandardCharsets.UTF_8.name());
    }
}
