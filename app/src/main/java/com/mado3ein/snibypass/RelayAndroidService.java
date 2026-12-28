package com.mado3ein.snibypass;

import android.annotation.SuppressLint;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;

import androidx.core.app.NotificationCompat;
import androidx.core.content.ContextCompat;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * One-click Android VpnService + Foreground Service.
 * In VPN Direct Mode: builds a TUN interface (excluding this app so zero routing loops occur),
 * starts hev-socks5-tunnel (with mapdns to prevent DNS poisoning), and feeds traffic into
 * RelayService + libciadpi.so + libwarp.so. In Classic Mode: runs the loopback relay only.
 */
public class RelayAndroidService extends VpnService {

    public static final String ACTION_START = "com.mado3ein.snibypass.action.START";
    public static final String ACTION_STOP = "com.mado3ein.snibypass.action.STOP";
    public static final String ACTION_RESTART = "com.mado3ein.snibypass.action.RESTART";

    private static final String CHANNEL_ID = "sni_relay";
    private static final int NOTIFICATION_ID = 1001;

    private ExecutorService worker;
    private PowerManager.WakeLock wakeLock;
    private volatile ParcelFileDescriptor vpnInterface;

    @Override
    public void onCreate() {
        super.onCreate();
        createChannel();
        worker = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "sb-service");
            t.setDaemon(true);
            return t;
        });
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            if (worker != null && !worker.isShutdown()) {
                worker.execute(this::stopEverythingAndSelf);
            } else {
                stopEverythingAndSelf();
            }
            return START_NOT_STICKY;
        }

        startInForeground(getString(R.string.notif_starting));
        final String requested = action;
        if (worker != null && !worker.isShutdown()) {
            worker.execute(() -> {
                Engine engine = Engine.get(getFilesDir());
                engine.setNativeLibDir(getApplicationInfo().nativeLibraryDir);
                boolean vpnMode = getSharedPreferences("sbi_ui", MODE_PRIVATE)
                        .getBoolean("vpn_direct_mode", true);
                engine.config().VPN_DIRECT_MODE = vpnMode;

                try {
                    stopVpnTunnel();
                    if (ACTION_RESTART.equals(requested)) {
                        engine.restart();
                    } else {
                        engine.start();
                    }
                    WarpEngine.start(getApplicationInfo().nativeLibraryDir, getFilesDir());
                    RelayService relay = engine.relay();
                    if (!relay.isRunning()) {
                        stopEverythingAndSelf();
                        return;
                    }

                    if (vpnMode) {
                        startVpnTunnel(relay.getLocalPort());
                        String engLabel = "shard-max".equals(engine.config().METHOD) && CiaDpiEngine.isActive()
                                ? "MAX-DPI (" + CiaDpiEngine.activeLabel() + ")"
                                : engine.config().METHOD.toUpperCase(Locale.US);
                        updateNotification("VPN فعال · " + engLabel);
                    } else {
     
