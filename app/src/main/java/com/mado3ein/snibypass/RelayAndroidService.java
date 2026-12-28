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
                    } else {                        updateNotification(getString(R.string.notif_running, relay.snapshot().listen));
                    }

                    if (engine.config().KEEP_CPU_AWAKE) {
                        acquireWakeLock();
                    } else {
                        releaseWakeLock();
                    }
                } catch (Exception e) {
                    String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                    LogBus.error("service: " + message);
                    stopVpnTunnel();
                    WarpEngine.stop();
                    engine.stop();
                    releaseWakeLock();
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                }
            });
        }
        return START_STICKY;
    }

    private void startVpnTunnel(int socksPort) throws IOException {
        if (!TProxyService.isLoaded()) {
            throw new IOException("libhev-socks5-tunnel.so load failed: " + TProxyService.getLoadError());
        }
        Builder builder = new Builder()
                .setSession("SNiBypass Max-DPI")
                .setMtu(1280)
                .addAddress("198.18.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("198.18.0.2");

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false);
        }
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (PackageManager.NameNotFoundException e) {
            LogBus.warn("vpn disallow self failed: " + e.getMessage());
        }

        ParcelFileDescriptor tun = builder.establish();
        if (tun == null) {
            throw new IOException("VPN permission not granted (tap START VPN again)");
        }
        vpnInterface = tun;

        File yaml = writeTunnelConfig(socksPort);
        try {
            TProxyService.start(yaml.getAbsolutePath(), tun.getFd());
        } catch (Throwable t) {
            stopVpnTunnel();
            throw new IOException("hev-socks5-tunnel start failed: " + t.getMessage(), t);
        }
        LogBus.ok("VPN active | TUN MTU=1280 | mapdns=198.18.0.2 -> SOCKS5 127.0.0.1:" + socksPort);
    }

    private File writeTunnelConfig(int socksPort) throws IOException {
        String yaml = "tunnel:\n"
                + "  mtu: 1280\n"
                + "  ipv4: 198.18.0.1\n"
                + "socks5:\n"
                + "  port: " + socksPort + "\n"
                + "  address: 127.0.0.1\n"
                + "  udp: 'udp'\n"
                + "mapdns:\n"
                + "  address: 198.18.0.2\n"
                + "  port: 53\n"
                + "  network: 100.64.0.0\n"
                + "  netmask: 255.192.0.0\n"
                + "  cache-size: 10000\n"
                + "misc:\n"
                + "  task-stack-size: 24576\n"
                + "  tcp-buffer-size: 8192\n"
                + "  connect-timeout: 5000\n"
                + "  read-write-timeout: 60000\n"
                + "  log-level: warn\n";
        File cfgFile = new File(getFilesDir(), "hev-tunnel.yml");
        try (FileOutputStream out = new FileOutputStream(cfgFile)) {
            out.write(yaml.getBytes(StandardCharsets.UTF_8));
            out.getFD().sync();
        }
        return cfgFile;
    }

    private void stopVpnTunnel() {
        try {
            TProxyService.stop();
        } catch (Throwable ignored) {
            // ignore
        }
        ParcelFileDescriptor tun = vpnInterface;
        vpnInterface = null;
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException ignored) {
                // ignore
            }
        }
    }

    private void stopEverythingAndSelf() {
        stopVpnTunnel();
        WarpEngine.stop();
        Engine engine = Engine.peek();
        if (engine != null) {
            engine.stop();
        }
                releaseWakeLock();
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    @Override
    public void onRevoke() {
        LogBus.warn("VPN revoked by system");
        if (worker != null && !worker.isShutdown()) {
            worker.execute(this::stopEverythingAndSelf);
        } else {
            stopEverythingAndSelf();
        }
        super.onRevoke();
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm != null && nm.getNotificationChannel(CHANNEL_ID) == null) {
                NotificationChannel channel = new NotificationChannel(CHANNEL_ID, getString(R.string.channel_name),
                        NotificationManager.IMPORTANCE_LOW);
                channel.setDescription(getString(R.string.channel_desc));
                channel.setShowBadge(false);
                nm.createNotificationChannel(channel);
            }
        }
    }

    private Notification buildNotification(String text) {
        Intent open = new Intent(this, MainActivity.class);
        open.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent content = PendingIntent.getActivity(this, 0, open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Intent stop = new Intent(this, RelayAndroidService.class).setAction(ACTION_STOP);
        PendingIntent stopPi = PendingIntent.getService(this, 1, stop,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        return new NotificationCompat.Builder(this, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_shield)
                .setContentTitle("SNiBypass Max-DPI")
                .setContentText(text)
                .setStyle(new NotificationCompat.BigTextStyle().bigText(text))
                .setContentIntent(content)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setSilent(true)
                .setShowWhen(false)
                .setCategory(NotificationCompat.CATEGORY_SERVICE)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
                .addAction(R.drawable.ic_stop, getString(R.string.notif_stop), stopPi)
                .build();
    }

    private void startInForeground(String text) {
        Notification notification = buildNotification(text);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, notification);
        }
    }

    private void updateNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null) {
            nm.notify(NOTIFICATION_ID, buildNotification(text));
        }
    }

    @SuppressLint("WakelockTimeout")
    private void acquireWakeLock() {
        try {
            if (wakeLock == null) {
                PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
                if (pm == null) {
                    return;
                }
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "SNiBypass:relay");
                wakeLock.setReferenceCounted(false);
            }
            if (!wakeLock.isHeld()) {
                wakeLock.acquire();
            }
        } catch (RuntimeException e) {
            LogBus.warn("wake-lock unavailable: " + e.getMessage());
        }
    }

    private void releaseWakeLock() {
        try {
            if (wakeLock != null && wakeLock.isHeld()) {
                wakeLock.release();
            }
        } catch (RuntimeException ignored) {
                        // nothing to release
        }
    }

    @Override
    public void onDestroy() {
        stopVpnTunnel();
        WarpEngine.stop();
        Engine engine = Engine.peek();
        if (engine != null && engine.isRunning()) {
            Thread stopper = new Thread(engine::stop, "sb-destroy-stop");
            stopper.setDaemon(true);
            stopper.start();
            try {
                stopper.join(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        releaseWakeLock();
        if (worker != null) {
            worker.shutdownNow();
        }
        super.onDestroy();
    }

    public static void send(Context context, String action) {
        Intent intent = new Intent(context, RelayAndroidService.class).setAction(action);
        if (ACTION_STOP.equals(action)) {
            context.startService(intent);
        } else {
            ContextCompat.startForegroundService(context, intent);
        }
    }
}

     
