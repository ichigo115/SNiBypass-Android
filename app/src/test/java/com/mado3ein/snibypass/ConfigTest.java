package com.mado3ein.snibypass;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class ConfigTest {

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    @Test
    public void defaultsMatchOptimalProfile() {
        Config cfg = new Config();
        assertTrue("fresh defaults must match optimal profile: " + cfg.optimalDiffs(),
                cfg.optimalDiffs().isEmpty());
        assertEquals("127.0.0.1", cfg.LISTEN_HOST);
        assertEquals(40443, cfg.LISTEN_PORT);
        assertEquals("shard", cfg.METHOD);
        assertEquals(5, cfg.TARGET_IPS.size());
        assertEquals("185.207.197.240:443", cfg.TARGET_IPS.get(0));
        assertEquals("185.207.197.240", cfg.TARGET_IP);
    }

    @Test
    public void shardProfilesFollowMethod() {
        Config cfg = new Config();
        cfg.SHARD_CHUNK_MIN = 5;
        cfg.SHARD_CHUNK_MAX = 11;
        cfg.SHARD_DELAY_MIN_MS = 1.5;
        cfg.SHARD_DELAY_MAX_MS = 4.5;

        double[] shard = cfg.shardProfile("shard");
        assertEquals(5.0, shard[0], 0.0);
        assertEquals(11.0, shard[1], 0.0);
        assertEquals(1.5, shard[2], 0.0);
        assertEquals(4.5, shard[3], 0.0);

        double[] max = cfg.shardProfile("shard-max");
        assertEquals(Config.SHARD_MAX_CHUNK_MIN, max[0], 0.0);
        assertEquals(Config.SHARD_MAX_CHUNK_MAX, max[1], 0.0);
        assertEquals(Config.SHARD_MAX_DELAY_MIN_MS, max[2], 0.0);
        assertEquals(Config.SHARD_MAX_DELAY_MAX_MS, max[3], 0.0);
    }

    @Test
    public void normalizeClampsAndRepairs() {
        Config cfg = new Config();
        cfg.LISTEN_HOST = "  ";
        cfg.LISTEN_PORT = 70000;
        cfg.TARGET_PORT = 0;
        cfg.METHOD = " MASK ";
        cfg.SHARD_CHUNK_MIN = 0;
        cfg.SHARD_CHUNK_MAX = 999;
        cfg.SHARD_DELAY_MIN_MS = -5;
        cfg.SHARD_DELAY_MAX_MS = 9999;
        cfg.CONNECT_TIMEOUT = 0.01;
        cfg.CONNECT_RETRIES = 99;
        cfg.PROBE_TIMEOUT = 100;
        cfg.HEALTH_INTERVAL = -3;
        cfg.COOLDOWN_SECONDS = -1;
        cfg.MAX_CONNECTIONS = 1;
        cfg.UPDATE_MAX = 0;
        cfg.LOG_LEVEL = "verbose";
        cfg.normalize();

        assertEquals("127.0.0.1", cfg.LISTEN_HOST);
        assertEquals(65535, cfg.LISTEN_PORT);
        assertEquals(1, cfg.TARGET_PORT);
        assertEquals("shard", cfg.METHOD); // unknown method falls back to shard
        assertEquals(1, cfg.SHARD_CHUNK_MIN);
        assertEquals(64, cfg.SHARD_CHUNK_MAX);
        assertEquals(0.0, cfg.SHARD_DELAY_MIN_MS, 0.0);
        assertEquals(200.0, cfg.SHARD_DELAY_MAX_MS, 0.0);
        assertEquals(0.5, cfg.CONNECT_TIMEOUT, 0.0);
        assertEquals(10, cfg.CONNECT_RETRIES);
        assertEquals(15.0, cfg.PROBE_TIMEOUT, 0.0);
        assertEquals(0, cfg.HEALTH_INTERVAL);
        assertEquals(0, cfg.COOLDOWN_SECONDS);
        assertEquals(8, cfg.MAX_CONNECTIONS);
        assertEquals(1, cfg.UPDATE_MAX);
        assertEquals("info", cfg.LOG_LEVEL);
    }

    @Test
    public void normalizeKeepsMaxAboveMin() {
        Config cfg = new Config();
        cfg.SHARD_CHUNK_MIN = 9;
        cfg.SHARD_CHUNK_MAX = 4;
        cfg.SHARD_DELAY_MIN_MS = 12;
        cfg.SHARD_DELAY_MAX_MS = 2;
        cfg.normalize();
        assertEquals(9, cfg.SHARD_CHUNK_MAX);
        assertEquals(12.0, cfg.SHARD_DELAY_MAX_MS, 0.0);
    }

    @Test
    public void targetListIsRepairedAndPrimaryKept() {
        Config cfg = new Config();
        cfg.TARGET_PORT = 8443;
        cfg.TARGET_IPS = new java.util.ArrayList<>(Arrays.asList(
                " 5.6.7.8 ", "5.6.7.8:8443", "8.8.8.8#tag", "bad", "10.0.0.1:443", "1.1.1.1:99999"));
        cfg.TARGET_IP = "9.9.9.9";
        cfg.normalize();
        // The primary TARGET_IP is prepended when its IP is not already listed;
        // private/invalid entries are format-checked only (loopback targets are
        // allowed for tests and local relays).
        assertEquals(Arrays.asList("9.9.9.9:8443", "5.6.7.8:8443", "8.8.8.8:8443", "10.0.0.1:443"),
                cfg.TARGET_IPS);
        assertEquals("9.9.9.9", cfg.TARGET_IP);

        cfg.TARGET_IPS = new java.util.ArrayList<>(Collections.singletonList("bad"));
        cfg.TARGET_IP = "also-bad";
        cfg.normalize();
        assertEquals(1, cfg.TARGET_IPS.size());
        assertEquals("185.207.197.240:8443", cfg.TARGET_IPS.get(0));
    }

    @Test
    public void ipv4ParsingAndEndpoints() {
        assertEquals(Long.valueOf(0x01020304L), Config.parseIpv4("1.2.3.4"));
        assertEquals(Long.valueOf(0xFFFFFFFFL), Config.parseIpv4("255.255.255.255"));
        assertNull(Config.parseIpv4("256.1.1.1"));
        assertNull(Config.parseIpv4("1.2.3"));
        assertNull(Config.parseIpv4("01.2.3.4"));
        assertNull(Config.parseIpv4("1.2.3.4 "));
        assertNull(Config.parseIpv4("::1"));

        assertEquals("1.2.3.4:443", Config.normEndpoint(" 1.2.3.4 ", 443));
        assertEquals("1.2.3.4:8443", Config.normEndpoint("1.2.3.4:8443", 443));
        assertEquals("1.2.3.4:443", Config.normEndpoint("1.2.3.4#see https://x", 443));
        assertNull(Config.normEndpoint("1.2.3.4:0", 443));
        assertNull(Config.normEndpoint("1.2.3.4:65536", 443));
        assertNull(Config.normEndpoint("example.com:443", 443));
        assertNull(Config.normEndpoint("1.2.3.4:443:1", 443));
        assertNull(Config.normEndpoint("[2001:db8::1]:443", 443));
        assertNull(Config.normEndpoint("", 443));
    }

    @Test
    public void cloudflareAndPublicRanges() {
        assertTrue(Config.isCloudflareIp("104.19.229.0"));
        assertTrue(Config.isCloudflareIp("104.16.0.1"));
        assertTrue(Config.isCloudflareIp("172.64.0.1"));
        assertTrue(Config.isCloudflareIp("131.0.72.1"));
        assertFalse(Config.isCloudflareIp("172.63.0.1"));
        assertFalse(Config.isCloudflareIp("185.207.197.240"));
        assertFalse(Config.isCloudflareIp("not-an-ip"));

        assertFalse(Config.isPublicIpv4("0.0.0.0"));
        assertFalse(Config.isPublicIpv4("10.0.0.1"));
        assertFalse(Config.isPublicIpv4("100.64.0.1"));
        assertFalse(Config.isPublicIpv4("100.127.255.254"));
        assertTrue(Config.isPublicIpv4("100.128.0.1"));
        assertFalse(Config.isPublicIpv4("127.0.0.1"));
        assertFalse(Config.isPublicIpv4("169.254.1.1"));
        assertFalse(Config.isPublicIpv4("172.16.0.1"));
        assertFalse(Config.isPublicIpv4("172.31.255.255"));
        assertTrue(Config.isPublicIpv4("172.32.0.1"));
        assertFalse(Config.isPublicIpv4("192.168.1.1"));
        assertFalse(Config.isPublicIpv4("192.0.2.1"));
        assertFalse(Config.isPublicIpv4("198.18.0.1"));
        assertFalse(Config.isPublicIpv4("203.0.113.5"));
        assertFalse(Config.isPublicIpv4("224.0.0.1"));
        assertFalse(Config.isPublicIpv4("255.255.255.255"));
        assertTrue(Config.isPublicIpv4("8.8.8.8"));
        assertTrue(Config.isPublicIpv4("185.207.197.240"));
    }

    @Test
    public void saveLoadRoundTrip() throws Exception {
        File file = new File(tmp.getRoot(), "nested/config.json");
        Config cfg = new Config();
        cfg.setPath(file);
        cfg.LISTEN_PORT = 50555;
        cfg.METHOD = "shard-max";
        cfg.TARGET_IPS = new java.util.ArrayList<>(Arrays.asList("8.8.8.8:443", "5.6.7.8:8443"));
        cfg.TARGET_IP = "8.8.8.8";
        cfg.SHARD_CHUNK_MIN = 4;
        cfg.SHARD_CHUNK_MAX = 9;
        cfg.SHARD_DELAY_MIN_MS = 1.25;
        cfg.SHARD_DELAY_MAX_MS = 6.5;
        cfg.CONNECT_RETRIES = 5;
        cfg.HEALTH_INTERVAL = 300;
        cfg.MAX_CONNECTIONS = 128;
        cfg.UPDATE_VERIFY = false;
        cfg.AUTO_UPDATE_ON_START = false;
        cfg.KEEP_CPU_AWAKE = false;
        cfg.LAST_UPDATE = "2026-01-02 03:04:05";
        cfg.LOG_LEVEL = "debug";
        cfg.UPDATE_SOURCES = new java.util.ArrayList<>(Arrays.asList(
                "https://example.com/a.txt", "https://example.com/b.txt"));
        cfg.save();

        assertTrue(file.isFile());
        Config loaded = Config.load(file);
        assertEquals(50555, loaded.LISTEN_PORT);
        assertEquals("shard-max", loaded.METHOD);
        assertEquals(Arrays.asList("8.8.8.8:443", "5.6.7.8:8443"), loaded.TARGET_IPS);
        assertEquals("8.8.8.8", loaded.TARGET_IP);
        assertEquals(4, loaded.SHARD_CHUNK_MIN);
        assertEquals(9, loaded.SHARD_CHUNK_MAX);
        assertEquals(1.25, loaded.SHARD_DELAY_MIN_MS, 0.0);
        assertEquals(6.5, loaded.SHARD_DELAY_MAX_MS, 0.0);
        assertEquals(5, loaded.CONNECT_RETRIES);
        assertEquals(300, loaded.HEALTH_INTERVAL);
        assertEquals(128, loaded.MAX_CONNECTIONS);
        assertFalse(loaded.UPDATE_VERIFY);
        assertFalse(loaded.AUTO_UPDATE_ON_START);
        assertFalse(loaded.KEEP_CPU_AWAKE);
        assertEquals("2026-01-02 03:04:05", loaded.LAST_UPDATE);
        assertEquals("debug", loaded.LOG_LEVEL);
        assertEquals(Arrays.asList("https://example.com/a.txt", "https://example.com/b.txt"),
                loaded.UPDATE_SOURCES);
        assertFalse(loaded.optimalDiffs().isEmpty());
    }

    @Test
    public void corruptOrMissingConfigFallsBackToDefaults() throws Exception {
        File file = tmp.newFile("broken.json");
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write("{not json".getBytes(StandardCharsets.UTF_8));
        }
        Config broken = Config.load(file);
        assertEquals(40443, broken.LISTEN_PORT);
        assertEquals("shard", broken.METHOD);
        assertTrue(broken.optimalDiffs().isEmpty());

        Config missing = Config.load(new File(tmp.getRoot(), "nope.json"));
        assertEquals("127.0.0.1", missing.LISTEN_HOST);
        assertEquals(5, missing.TARGET_IPS.size());
    }

    @Test
    public void toleratedObjectAndStringListShapes() throws Exception {
        File file = tmp.newFile("shapes.json");
        String json = "{"
                + "\"TARGET_IPS\":[{\"ip\":\"8.8.8.8\",\"port\":8443},{\"address\":\"5.6.7.8\"},\"1.1.1.1\"],"
                + "\"UPDATE_SOURCES\":\"https://a.test/1.txt\\nhttps://b.test/2.txt,https://c.test/3.txt\","
                + "\"METHOD\":\"OFF\","
                + "\"LISTEN_PORT\":\"41000\""
                + "}";
        Files.write(file.toPath(), json.getBytes(StandardCharsets.UTF_8));
        Config cfg = Config.load(file);
        assertEquals(Arrays.asList("8.8.8.8:8443", "5.6.7.8:443", "1.1.1.1:443"), cfg.TARGET_IPS);
        assertEquals(Arrays.asList("https://a.test/1.txt", "https://b.test/2.txt", "https://c.test/3.txt"),
                cfg.UPDATE_SOURCES);
        assertEquals("off", cfg.METHOD);
        assertEquals(41000, cfg.LISTEN_PORT);
    }

    @Test
    public void applyOptimalRestoresTunedValuesAndKeepsIdentity() {
        Config cfg = new Config();
        cfg.METHOD = "shard-max";
        cfg.LISTEN_PORT = 45678;
        cfg.TARGET_IPS = new java.util.ArrayList<>(Arrays.asList("8.8.8.8:443"));
        cfg.TARGET_IP = "8.8.8.8";
        cfg.SHARD_CHUNK_MIN = 12;
        cfg.SHARD_CHUNK_MAX = 16;
        cfg.CONNECT_RETRIES = 1;
        cfg.HEALTH_INTERVAL = 5;
        cfg.KEEP_CPU_AWAKE = false;
        cfg.OPTIMAL_SETTINGS.size();
        assertFalse(cfg.optimalDiffs().isEmpty());

        List<String> changed = cfg.applyOptimal();
        assertTrue(changed.contains("SHARD_CHUNK_MIN"));
        assertTrue(changed.contains("KEEP_CPU_AWAKE"));
        assertTrue(cfg.optimalDiffs().isEmpty());
        assertEquals("shard-max", cfg.METHOD);
        assertEquals(45678, cfg.LISTEN_PORT);
        assertEquals(Collections.singletonList("8.8.8.8:443"), cfg.TARGET_IPS);
        assertTrue(cfg.KEEP_CPU_AWAKE);
        assertEquals(60, cfg.HEALTH_INTERVAL);
        assertEquals(3, cfg.CONNECT_RETRIES);
    }

    @Test
    public void updateAgeUsesTimestamp() {
        Config cfg = new Config();
        cfg.LAST_UPDATE = "";
        assertEquals(-1.0, cfg.updateAgeHours(), 0.0);
        cfg.LAST_UPDATE = "2000-01-01 00:00:00";
        assertTrue(cfg.updateAgeHours() > 24 * 365);
        assertNotNull(cfg.copy());
        assertEquals(cfg.LISTEN_PORT, cfg.copy().LISTEN_PORT);
        assertFalse(Config.randomHex(8).isEmpty());
        assertEquals(16, Config.randomHex(8).length());
    }
}
