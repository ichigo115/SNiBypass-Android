package com.mado3ein.snibypass;

/**
 * JNI bridge to heiher/hev-socks5-tunnel (built with PKGNAME=com/mado3ein/snibypass, CLSNAME=TProxyService).
 * Method signatures match src/hev-jni.c strictly:
 *   TProxyStartService(Ljava/lang/String;I)V
 *   TProxyStopService()V
 *   TProxyGetStats()[J
 */
public final class TProxyService {

    private static volatile boolean loaded = false;
    private static volatile boolean running = false;
    private static volatile String loadError = "";

    static {
        try {
            System.loadLibrary("hev-socks5-tunnel");
            loaded = true;
        } catch (Throwable t) {
            loaded = false;
            loadError = t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
        }
    }

    private TProxyService() {
    }

    public static boolean isLoaded() {
        return loaded;
    }

    public static String getLoadError() {
        return loadError;
    }

    public static boolean isRunning() {
        return running;
    }

    public static synchronized void start(String configPath, int fd) {
        TProxyStartService(configPath, fd);
        running = true;
    }

    public static synchronized void stop() {
        if (!loaded || !running) {
            running = false;
            return;
        }
        try {
            TProxyStopService();
        } finally {
            running = false;
        }
    }

    public static native boolean TProxyStartService(String configPath, int fd);

    public static native boolean TProxyStopService();

    public static native long[] TProxyGetStats();
}
