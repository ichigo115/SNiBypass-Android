package com.mado3ein.snibypass;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

/** Process-wide owner of the config, target pool and relay engine. */
public final class Engine {

    private static Engine instance;

    private final File configFile;
    private final Config cfg;
    private final TargetPool pool;
    private final RelayService relay;
    private final AtomicBoolean starting = new AtomicBoolean(false);

    private Engine(File filesDir) {
        if (filesDir != null && !filesDir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            filesDir.mkdirs();
        }
        configFile = new File(filesDir, "config.json");
        cfg = Config.load(configFile);
        pool = new TargetPool(TargetPool.makeTargets(cfg.TARGET_IPS, cfg.TARGET_PORT));
        relay = new RelayService(cfg, pool);
    }

    public static synchronized Engine get(File filesDir) {
        if (instance == null) {
            instance = new Engine(filesDir);
        }
        return instance;
    }

    public static synchronized Engine peek() {
        return instance;
    }

    public File configFile() {
        return configFile;
    }

    public Config config() {
        return cfg;
    }

    public TargetPool pool() {
        return pool;
    }

    public RelayService relay() {
        return relay;
    }

    public boolean isRunning() {
        return relay.isRunning();
    }

    public boolean isStarting() {
        return starting.get();
    }

    /** Reloads the target pool from the current config (after manual edits). */
    public void refreshPool() {
        pool.setTargets(TargetPool.makeTargets(cfg.TARGET_IPS, cfg.TARGET_PORT));
    }

    /**
     * Auto-updates stale IPs when enabled, then starts the relay. Blocking:
     * never call on the Android main thread.
     */
    public void start() throws IOException {
        if (!starting.compareAndSet(false, true)) {
            return;
        }
        try {
            if (relay.isRunning()) {
                return;
            }
            try {
                Updater.UpdateReport auto = Updater.maybeAutoUpdate(cfg, pool, LogBus::info);
                if (auto != null) {
                    if (auto.ok) {
                        LogBus.ok("auto update: refreshed target list from GitHub");
                    } else {
                        LogBus.warn("auto update skipped: " + String.join("; ", auto.errors));
                    }
                }
            } catch (RuntimeException e) {
                LogBus.warn("auto update failed: " + e.getMessage());
            }
            relay.start();
        } finally {
            starting.set(false);
        }
    }

    public void stop() {
        relay.stop();
    }

    public void restart() throws IOException {
        relay.stop();
        start();
    }
}
