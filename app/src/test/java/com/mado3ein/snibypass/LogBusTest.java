package com.mado3ein.snibypass;

import org.junit.Before;
import org.junit.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class LogBusTest {

    @Before
    public void reset() {
        LogBus.clear();
        LogBus.setMinLevel("debug");
    }

    @Test
    public void recordsEntriesAndLevels() {
        LogBus.debug("d1");
        LogBus.info("i1");
        LogBus.ok("o1");
        LogBus.warn("w1");
        LogBus.error("e1");
        List<LogBus.Entry> entries = LogBus.snapshot();
        assertEquals(5, entries.size());
        assertEquals("debug", entries.get(0).level);
        assertEquals("d1", entries.get(0).message);
        assertEquals("info", entries.get(1).level);
        assertEquals("ok", entries.get(2).level);
        assertEquals("warn", entries.get(3).level);
        assertEquals("error", entries.get(4).level);
        assertTrue(entries.get(0).time > 0);
        assertFalse(entries.get(0).stamp().isEmpty());
        LogBus.log(null, null);
        assertEquals("info", LogBus.snapshot().get(5).level);
        assertEquals("", LogBus.snapshot().get(5).message);
    }

    @Test
    public void minimumLevelFilters() {
        LogBus.setMinLevel("warn");
        LogBus.debug("d");
        LogBus.info("i");
        LogBus.warn("w");
        LogBus.error("e");
        List<LogBus.Entry> entries = LogBus.snapshot();
        assertEquals(2, entries.size());
        assertEquals("w", entries.get(0).message);
        assertEquals("e", entries.get(1).message);

        LogBus.clear();
        LogBus.setMinLevel("error");
        LogBus.warn("hidden");
        LogBus.error("shown");
        assertEquals(1, LogBus.snapshot().size());
        LogBus.setMinLevel("bogus");
        LogBus.info("info passes default level");
        assertEquals(2, LogBus.snapshot().size());
    }

    @Test
    public void ringBufferIsBounded() {
        for (int i = 0; i < LogBus.MAX_ENTRIES + 25; i++) {
            LogBus.info("entry-" + i);
        }
        List<LogBus.Entry> entries = LogBus.snapshot();
        assertEquals(LogBus.MAX_ENTRIES, entries.size());
        assertEquals("entry-25", entries.get(0).message);
        assertEquals("entry-" + (LogBus.MAX_ENTRIES + 24), entries.get(entries.size() - 1).message);
    }

    @Test
    public void listenersAreNotifiedAndIsolated() {
        List<String> seen = new CopyOnWriteArrayList<>();
        LogBus.Listener broken = entry -> {
            throw new IllegalStateException("boom");
        };
        LogBus.Listener good = entry -> seen.add(entry.level + ":" + entry.message);
        LogBus.addListener(broken);
        LogBus.addListener(good);
        try {
            LogBus.ok("hello");
            LogBus.warn("careful");
            assertEquals(2, seen.size());
            assertEquals("ok:hello", seen.get(0));
            assertEquals("warn:careful", seen.get(1));
        } finally {
            LogBus.removeListener(broken);
            LogBus.removeListener(good);
        }
        LogBus.info("after-remove");
        assertEquals(2, seen.size());
        // snapshot must be an independent copy
        List<LogBus.Entry> snap = LogBus.snapshot();
        int size = snap.size();
        LogBus.info("extra");
        assertEquals(size, snap.size());
    }

    @Test
    public void clearEmptiesEntries() {
        LogBus.info("x");
        assertFalse(LogBus.snapshot().isEmpty());
        LogBus.clear();
        assertTrue(LogBus.snapshot().isEmpty());
    }
}
