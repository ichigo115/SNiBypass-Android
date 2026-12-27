package com.mado3ein.snibypass;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;

/** Tiny in-memory event log shared by the relay, updater, tester and UI. */
public final class LogBus {

    public static final int MAX_ENTRIES = 240;

    public static final class Entry {
        public final long time;
        public final String level;
        public final String message;

        Entry(long time, String level, String message) {
            this.time = time;
            this.level = level;
            this.message = message;
        }

        public String stamp() {
            return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date(time));
        }
    }

    public interface Listener {
        void onLog(Entry entry);
    }

    private static final ArrayDeque<Entry> ENTRIES = new ArrayDeque<>();
    private static final CopyOnWriteArrayList<Listener> LISTENERS = new CopyOnWriteArrayList<>();
    private static volatile int minPriority = 1;

    private LogBus() {
    }

    public static void setMinLevel(String level) {
        minPriority = priority(level == null ? "info" : level);
    }

    private static int priority(String level) {
        switch (level == null ? "" : level.toLowerCase(Locale.US)) {
            case "debug":
                return 0;
            case "warn":
                return 2;
            case "error":
                return 3;
            default:
                return 1;
        }
    }

    public static void log(String level, String message) {
        String lv = level == null ? "info" : level.toLowerCase(Locale.US);
        if (priority(lv) < minPriority) {
            return;
        }
        Entry entry = new Entry(System.currentTimeMillis(), lv, message == null ? "" : message);
        synchronized (ENTRIES) {
            ENTRIES.addLast(entry);
            while (ENTRIES.size() > MAX_ENTRIES) {
                ENTRIES.removeFirst();
            }
        }
        for (Listener listener : LISTENERS) {
            try {
                listener.onLog(entry);
            } catch (RuntimeException ignored) {
                // a broken UI listener must never hurt the relay
            }
        }
    }

    public static void debug(String message) {
        log("debug", message);
    }

    public static void info(String message) {
        log("info", message);
    }

    public static void ok(String message) {
        log("ok", message);
    }

    public static void warn(String message) {
        log("warn", message);
    }

    public static void error(String message) {
        log("error", message);
    }

    public static List<Entry> snapshot() {
        synchronized (ENTRIES) {
            return new ArrayList<>(ENTRIES);
        }
    }

    public static void clear() {
        synchronized (ENTRIES) {
            ENTRIES.clear();
        }
    }

    public static void addListener(Listener listener) {
        if (listener != null) {
            LISTENERS.addIfAbsent(listener);
        }
    }

    public static void removeListener(Listener listener) {
        LISTENERS.remove(listener);
    }
}
