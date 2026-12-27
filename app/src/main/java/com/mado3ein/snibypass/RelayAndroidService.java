package com.mado3ein.snibypass;

import android.annotation.SuppressLint;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.os.PowerManager;

import androidx.core.app.NotificationCompat;
import androidx.core.content.ContextCompat;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Foreground service that owns the relay lifetime. The relay itself is pure
 * Java sockets; the wake-lock is optional (Settings) and only held while the
 * user has the relay running.
 */
public class RelayAndroidService extends Service {

    public static final String ACTION_START = "com.mado3ein.snibypass.action.START";
    public static final String ACTION_STOP = "com.mado3ein.snibypass.action.STOP";
    public static final String ACTION_RESTART = "com.mado3ein.snibypass.action.RESTART";

    private static final String CHANNEL_ID = "sni_relay";
    private static final int NOTIFICATION_ID = 1001;

    private ExecutorService worker;
    private PowerManager.WakeLock wakeLock;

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
                worker.execute(() -> {
                    Engine engine = Engine.peek();
                    if (engine != null) {
                        engine.stop();
                    }
                    releaseWakeLock();
                    stopForeground(STOP_FOREGROUND_REMOVE);
                    stopSelf();
                });
            } else {
                releaseWakeLock();
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
            }
            return START_NOT_STICKY;
        }

        startInForeground(getString(R.string.notif_starting));
        final String requested = action;
        if (worker != null && !worker.isShutdown()) {
            worker.execute(() -> {
                Engine engine = Engine.get(getFilesDir());
                try {
                    if (ACTION_RESTART.equals(requested)) {
                        engine.restart();
                    } else {
                        engine.start();
                    }
                    RelayService relay = engine.relay();
                    if (relay.isRunning()) {
                        updateNotification(getString(R.string.notif_running, relay.snapshot().listen));
                        if (engine.config().KEEP_CPU_AWAKE) {
                            acquireWakeLock();
                        } else {
                            releaseWakeLock();
                        }
                    } else {
                        updateNotification(getString(R.string.notif_stopped));
                        releaseWakeLock();
                    }
                } catch (Exception e) {
                    String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                    LogBus.error("service: " + message);
                    updateNotification("Relay failed: " + message);
                    releaseWakeLock();
                }
            });
        }
        return START_STICKY;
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
                .setContentTitle("SNiBypass · " + getString(R.string.app_name))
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
            // Older releases do not know FOREGROUND_SERVICE_TYPE_SPECIAL_USE;
            // the manifest-declared type is honoured automatically.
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

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    /** Starts or stops the foreground relay service from an Activity/UI. */
    public static void send(Context context, String action) {
        Intent intent = new Intent(context, RelayAndroidService.class).setAction(action);
        if (ACTION_STOP.equals(action)) {
            context.startService(intent);
        } else {
            ContextCompat.startForegroundService(context, intent);
        }
    }
}
