package com.mado3ein.snibypass;

import org.junit.Before;
import org.junit.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class TargetPoolTest {

    @Before
    public void resetLog() {
        LogBus.clear();
        LogBus.setMinLevel("debug");
    }

    @Test
    public void makeTargetsNormalizesAndDeduplicates() {
        List<TargetPool.Target> targets = TargetPool.makeTargets(Arrays.asList(
                "8.8.8.8", "8.8.8.8:443", "5.6.7.8:8443", "bad", "example.com:443", " 1.1.1.1 ", null),
                443);
        assertEquals(3, targets.size());
        assertEquals("8.8.8.8:443", targets.get(0).key());
        assertEquals("5.6.7.8:8443", targets.get(1).key());
        assertEquals("1.1.1.1:443", targets.get(2).key());
        assertEquals(8443, targets.get(1).port);
        assertTrue(TargetPool.makeTargets(null, 443).isEmpty());
        assertTrue(TargetPool.makeTargetsFromTargets(null).isEmpty());
    }

    @Test
    public void probeAllMarksOnlineAndOfflineTargets() throws Exception {
        int livePort = freePort();
        int deadPort = freePort();
        try (ServerSocket live = new ServerSocket(livePort, 5, InetAddress.getByName("127.0.0.1"))) {
            List<TargetPool.Target> targets = new ArrayList<>();
            targets.add(new TargetPool.Target("127.0.0.1", livePort));
            targets.add(new TargetPool.Target("127.0.0.1", deadPort));
            TargetPool pool = new TargetPool(targets);
            assertEquals(2, pool.size());
            assertEquals(0, pool.testedCount());
            assertEquals("untested", pool.rows().get(0).status);
            assertEquals(2, pool.healthyCount());

            List<TargetPool.Row> rows = pool.probeAll(0.8, 2, false);
            assertEquals(2, rows.size());
            assertEquals(2, pool.testedCount());
            assertEquals(1, pool.healthyCount());

            TargetPool.Row liveRow = pool.rows().get(0);
            TargetPool.Row deadRow = pool.rows().get(1);
            assertEquals("online", liveRow.status);
            assertNotNull(liveRow.latencyMs);
            assertTrue(liveRow.latencyMs >= 0);
            assertEquals("offline", deadRow.status);
            assertNull(deadRow.latencyMs);

            // onlyUntested skips already tested targets
            pool.probeAll(0.8, 2, true);
            assertEquals(2, pool.testedCount());
        }
    }

    @Test
    public void failoverOrderCoolsDownAndRecovers() {
        TargetPool pool = new TargetPool(TargetPool.makeTargets(
                Arrays.asList("8.8.8.8:443", "5.6.7.8:443", "1.1.1.1:443"), 443));
        List<TargetPool.Target> t = pool.targets();
        TargetPool.Target a = t.get(0);
        TargetPool.Target b = t.get(1);
        TargetPool.Target c = t.get(2);

        pool.markFail(a, 30.0);
        pool.markOk(b, 25.0);
        pool.markOk(c, 12.0);

        // unhealthy/cooling target goes last, healthy ones ordered by latency
        List<TargetPool.Target> cands = pool.candidates(3);
        assertEquals(3, cands.size());
        assertEquals(a.key(), cands.get(2).key());
        assertEquals(c.key(), cands.get(0).key());
        assertEquals(b.key(), cands.get(1).key());

        TargetPool.Row rowA = pool.rows().get(0);
        assertTrue(rowA.status.startsWith("cool"));
        assertTrue(rowA.cooldown > 0);
        assertEquals(1, rowA.fails);
        assertEquals(b.key(), pool.rows().get(1).target);
        assertEquals("online", pool.rows().get(1).status);
        assertEquals(2, pool.healthyCount());

        // cooldown 0 = immediate recovery candidate; all three are selectable again
        pool.markFail(a, 0.0);
        pool.markOk(a, 5.0);
        List<TargetPool.Target> after = pool.candidates(3);
        assertEquals(3, after.size());
        List<String> afterKeys = new ArrayList<>();
        for (TargetPool.Target target : after) {
            afterKeys.add(target.key());
        }
        assertTrue(afterKeys.contains(a.key()));
        assertEquals(3, pool.healthyCount());

        // sortedByLatency ignores round-robin rotation and orders purely by latency
        List<TargetPool.Target> sorted = pool.sortedByLatency();
        assertEquals(a.key(), sorted.get(0).key());
        assertEquals(c.key(), sorted.get(1).key());
        assertEquals(b.key(), sorted.get(2).key());
    }

    @Test
    public void offlineTargetsStayBehindHealthyOnesUntilRecovered() throws Exception {
        int livePort = freePort();
        int deadPort = freePort();
        try (ServerSocket live = new ServerSocket(livePort, 5, InetAddress.getByName("127.0.0.1"))) {
            TargetPool pool = new TargetPool(TargetPool.makeTargets(
                    Arrays.asList("127.0.0.1:" + deadPort, "127.0.0.1:" + livePort), 443));
            pool.probeAll(0.8, 2, false);
            TargetPool.Target dead = pool.targets().get(0);
            TargetPool.Target alive = pool.targets().get(1);
            assertEquals("offline", pool.rows().get(0).status);
            assertEquals(1, pool.healthyCount());
            // the probe-failed target must never rotate into the healthy head
            for (int i = 0; i < 4; i++) {
                List<TargetPool.Target> c = pool.candidates(1);
                assertEquals(1, c.size());
                assertEquals(alive.key(), c.get(0).key());
            }

            // cooldown already elapsed but the last attempt failed: still offline, behind live
            pool.markOk(alive, 30.0);
            pool.markOk(dead, 10.0);
            pool.markFail(dead, 0.0);
            assertEquals("offline", pool.rows().get(0).status);
            assertEquals(1, pool.healthyCount());
            List<TargetPool.Target> both = pool.candidates(2);
            assertEquals(alive.key(), both.get(0).key());
            assertEquals(dead.key(), both.get(1).key());

            // a success recovers it and puts it back into the healthy tier
            pool.markOk(dead, 10.0);
            assertEquals("online", pool.rows().get(0).status);
            assertEquals(2, pool.healthyCount());
        }
    }

    @Test
    public void rotationOnlyAmongSimilarLatencyHealthyTargets() {
        TargetPool pool = new TargetPool(TargetPool.makeTargets(Arrays.asList(
                "8.8.8.8:443", "5.6.7.8:443", "1.1.1.1:443"), 443));
        List<TargetPool.Target> t = pool.targets();
        TargetPool.Target fastA = t.get(0);
        TargetPool.Target slow = t.get(1);
        TargetPool.Target fastB = t.get(2);
        pool.markOk(fastA, 5.0);
        pool.markOk(slow, 180.0);
        pool.markOk(fastB, 6.0);

        List<String> firsts = new ArrayList<>();
        for (int i = 0; i < 4; i++) {
            List<TargetPool.Target> c = pool.candidates(3);
            assertEquals(3, c.size());
            assertEquals("much slower target must stay last", slow.key(), c.get(2).key());
            String head = c.get(0).key();
            assertTrue(head.equals(fastA.key()) || head.equals(fastB.key()));
            firsts.add(head);
        }
        assertTrue(firsts.contains(fastA.key()));
        assertTrue(firsts.contains(fastB.key()));
    }

    @Test
    public void rotationAndLimitOnHealthyTargets() {
        TargetPool pool = new TargetPool(TargetPool.makeTargets(Arrays.asList(
                "8.8.8.8:443", "5.6.7.8:443", "1.1.1.1:443"), 443));
        List<TargetPool.Target> t = pool.targets();
        for (TargetPool.Target target : t) {
            pool.markOk(target, 20.0);
        }
        List<TargetPool.Target> first = pool.candidates(2);
        List<TargetPool.Target> second = pool.candidates(2);
        assertEquals(2, first.size());
        assertEquals(2, second.size());
        assertFalse(first.get(0).key().equals(second.get(0).key()));
        assertEquals(first.get(1).key(), second.get(0).key());
        List<TargetPool.Target> all = pool.candidates(99);
        assertEquals(3, all.size());
    }

    @Test
    public void setTargetsKeepsStateForSurvivingTargets() {
        TargetPool pool = new TargetPool(TargetPool.makeTargets(
                Collections.singletonList("8.8.8.8:443"), 443));
        TargetPool.Target a = pool.targets().get(0);
        pool.markOk(a, 12.5);
        assertEquals("online", pool.rows().get(0).status);

        pool.setTargets(TargetPool.makeTargets(Arrays.asList("5.6.7.8:443", "8.8.8.8:443"), 443));
        List<TargetPool.Row> rows = pool.rows();
        assertEquals(2, rows.size());
        assertEquals("5.6.7.8:443", rows.get(0).target);
        assertEquals("untested", rows.get(0).status);
        assertEquals("8.8.8.8:443", rows.get(1).target);
        assertEquals("online", rows.get(1).status);
        assertEquals(12.5, rows.get(1).latencyMs, 0.0);
    }

    @Test
    public void timedProbeHandlesClosedPort() throws IOException {
        int deadPort = freePort();
        TargetPool.ProbeResult r = TargetPool.timedProbe("127.0.0.1", deadPort, 0.5);
        assertFalse(r.ok);
        assertNull(r.latencyMs);
    }

    private static int freePort() throws IOException {
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            return s.getLocalPort();
        }
    }
}
