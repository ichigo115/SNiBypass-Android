package com.mado3ein.snibypass;

import android.Manifest;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.annotation.ColorRes;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.core.content.res.ResourcesCompat;

import com.google.android.material.bottomnavigation.BottomNavigationView;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.chip.Chip;
import com.google.android.material.chip.ChipGroup;
import com.google.android.material.materialswitch.MaterialSwitch;
import com.google.android.material.snackbar.Snackbar;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class MainActivity extends AppCompatActivity {

    private Engine engine;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private boolean resumed = false;
    private int currentTab = 0;
    private boolean syncingChips = false;
    private boolean busyProbe = false;
    private boolean busySync = false;
    private boolean busyAutotest = false;
    private boolean checkingUpdate = false;
    private long lastUpdateCheckAt = 0L;
    private String lastUpdateUrl = "";
    private static final long UPDATE_CHECK_INTERVAL_MS = 6L * 60L * 60L * 1000L;
    private static final String UPDATE_PREFS = "sni_update";
    private static final String UI_PREFS = "sbi_ui";
    private static final String PREF_DONATE_SHOW = "donate_show";
    private static final String PREF_DONATE_EXPANDED = "donate_expanded";

    /** Donation wallet addresses (shown on the support card; tap to copy). */
    public static final String ADDR_BNB = "0x7cc924A20F2845B20adA9a376bA994E9195C015F";
    public static final String ADDR_TRON = "TUA59Mz1M34c8QdhWXvtogz6PdfbrboU2U";
    public static final String ADDR_BTC = "bc1q9a77axpz3s3c0vpxgegrpg0dfc2lc6jv2u75hs";

    private String lastLogsSignature = "";
    private String lastPreviewSignature = "";
    private String lastPoolSignature = "\u0000";
    private int lastUiState = -1;

    // top + nav
    private TextView topStatus;
    private BottomNavigationView bottomNav;
    private View tabHome;
    private View tabTargets;
    private View tabLogs;
    private View tabSettings;

    // home
    private View donateCard;
    private View donateHeader;
    private View donateBody;
    private ImageView donateChevron;
    private TextView donateSubtitle;
    private boolean donateExpanded = true;
    private TextView homeAddress;
    private MaterialButton btnToggle;
    private ChipGroup methodGroup;
    private Chip chipShard;
    private Chip chipShardMax;
    private Chip chipOff;
    private TextView statConnections;
    private TextView statActive;
    private TextView statShards;
    private TextView statDown;
    private TextView statTrafficNote;
    private TextView homeTargetsSummary;
    private LinearLayout homeTargets;
    private TextView btnHomeProbe;
    private TextView btnHomeSync;
    private TextView btnHomeLogs;
    private EditText autoDomain;
    private MaterialButton btnAutotest;
    private TextView autotestResult;
    private TextView homeLog;

    // targets
    private TextView poolSyncInfo;
    private LinearLayout poolList;
    private TextView poolProbeBtn;
    private TextView poolSyncBtn;
    private MaterialButton btnAddTarget;
    private MaterialButton btnResetPool;

    // logs
    private TextView btnCopyLogs;
    private TextView btnClearLogs;
    private ScrollView logsScroll;
    private TextView logsText;

    // settings
    private TextView settingsStatus;
    private EditText inputPort;
    private EditText inputConnectTimeout;
    private EditText inputChunkMin;
    private EditText inputChunkMax;
    private EditText inputDelayMin;
    private EditText inputDelayMax;
    private EditText inputRetries;
    private EditText inputProbeTimeout;
    private EditText inputHealthInterval;
    private EditText inputCooldown;
    private EditText inputMaxConns;
    private EditText inputUpdateMax;
    private EditText inputUpdateAge;
    private MaterialSwitch switchAutoUpdate;
    private MaterialSwitch switchUpdateVerify;
    private MaterialSwitch switchKeepAwake;
    private MaterialSwitch switchShowDonate;
    private MaterialButton btnSaveSettings;
    private MaterialButton btnOptimalSettings;
    private TextView linkGithub;
    private TextView linkChannel;
    private TextView settingsUpdateStatus;
    private MaterialButton btnCheckUpdate;
    private TextView settingsVersion;

    private final Runnable ticker = new Runnable() {
        @Override
        public void run() {
            if (!resumed) {
                return;
            }
            refreshTick();
            handler.postDelayed(this, 1000L);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        engine = Engine.get(getFilesDir());
        bindViews();
        setupNavigation();
        setupListeners();
        loadSettings();
        restoreUpdateState();
        maybeAutoCheckUpdate();
        requestNotificationPermissionIfNeeded();
        selectTab(0);
    }

    @Override
    protected void onResume() {
        super.onResume();
        resumed = true;
        handler.removeCallbacks(ticker);
        handler.post(ticker);
    }

    @Override
    protected void onPause() {
        resumed = false;
        handler.removeCallbacks(ticker);
        super.onPause();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        refreshTick();
    }

    private void bindViews() {
        topStatus = findViewById(R.id.top_status);
        bottomNav = findViewById(R.id.bottom_nav);
        tabHome = findViewById(R.id.tab_home);
        tabTargets = findViewById(R.id.tab_targets);
        tabLogs = findViewById(R.id.tab_logs);
        tabSettings = findViewById(R.id.tab_settings);

        donateCard = findViewById(R.id.donate_card);
        donateHeader = findViewById(R.id.donate_header);
        donateBody = findViewById(R.id.donate_body);
        donateChevron = findViewById(R.id.donate_chevron);
        donateSubtitle = findViewById(R.id.donate_subtitle);
        ((TextView) findViewById(R.id.donate_bnb_addr)).setText(ADDR_BNB);
        ((TextView) findViewById(R.id.donate_tron_addr)).setText(ADDR_TRON);
        ((TextView) findViewById(R.id.donate_btc_addr)).setText(ADDR_BTC);
        homeAddress = findViewById(R.id.home_address);
        btnToggle = findViewById(R.id.btn_toggle);
        methodGroup = findViewById(R.id.method_group);
        chipShard = findViewById(R.id.chip_shard);
        chipShardMax = findViewById(R.id.chip_shard_max);
        chipOff = findViewById(R.id.chip_off);
        statConnections = findViewById(R.id.stat_connections);
        statActive = findViewById(R.id.stat_active);
        statShards = findViewById(R.id.stat_shards);
        statDown = findViewById(R.id.stat_down);
        statTrafficNote = findViewById(R.id.stat_traffic_note);
        homeTargetsSummary = findViewById(R.id.home_targets_summary);
        homeTargets = findViewById(R.id.home_targets);
        btnHomeProbe = findViewById(R.id.btn_home_probe);
        btnHomeSync = findViewById(R.id.btn_home_sync);
        btnHomeLogs = findViewById(R.id.btn_home_logs);
        autoDomain = findViewById(R.id.auto_domain);
        btnAutotest = findViewById(R.id.btn_autotest);
        autotestResult = findViewById(R.id.autotest_result);
        homeLog = findViewById(R.id.home_log);
        homeLog.setMaxLines(8);
        homeLog.setEllipsize(TextUtils.TruncateAt.END);

        poolSyncInfo = findViewById(R.id.pool_sync_info);
        poolList = findViewById(R.id.pool_list);
        poolProbeBtn = findViewById(R.id.pool_probe_btn);
        poolSyncBtn = findViewById(R.id.pool_sync_btn);
        btnAddTarget = findViewById(R.id.btn_add_target);
        btnResetPool = findViewById(R.id.btn_reset_pool);

        btnCopyLogs = findViewById(R.id.btn_copy_logs);
        btnClearLogs = findViewById(R.id.btn_clear_logs);
        logsScroll = findViewById(R.id.logs_scroll);
        logsText = findViewById(R.id.logs_text);

        settingsStatus = findViewById(R.id.settings_status);
        inputPort = findViewById(R.id.input_port);
        inputConnectTimeout = findViewById(R.id.input_connect_timeout);
        inputChunkMin = findViewById(R.id.input_chunk_min);
        inputChunkMax = findViewById(R.id.input_chunk_max);
        inputDelayMin = findViewById(R.id.input_delay_min);
        inputDelayMax = findViewById(R.id.input_delay_max);
        inputRetries = findViewById(R.id.input_retries);
        inputProbeTimeout = findViewById(R.id.input_probe_timeout);
        inputHealthInterval = findViewById(R.id.input_health_interval);
        inputCooldown = findViewById(R.id.input_cooldown);
        inputMaxConns = findViewById(R.id.input_max_conns);
        inputUpdateMax = findViewById(R.id.input_update_max);
        inputUpdateAge = findViewById(R.id.input_update_age);
        switchAutoUpdate = findViewById(R.id.switch_auto_update);
        switchUpdateVerify = findViewById(R.id.switch_update_verify);
        switchKeepAwake = findViewById(R.id.switch_keep_awake);
        switchShowDonate = findViewById(R.id.switch_show_donate);
        btnSaveSettings = findViewById(R.id.btn_save_settings);
        btnOptimalSettings = findViewById(R.id.btn_optimal_settings);
        linkGithub = findViewById(R.id.link_github);
        linkChannel = findViewById(R.id.link_channel);
        settingsUpdateStatus = findViewById(R.id.settings_update_status);
        btnCheckUpdate = findViewById(R.id.btn_check_update);
        settingsVersion = findViewById(R.id.settings_version);
    }

    private void setupNavigation() {
        bottomNav.setOnItemSelectedListener(item -> {
            int id = item.getItemId();
            if (id == R.id.nav_home) {
                selectTab(0);
            } else if (id == R.id.nav_targets) {
                selectTab(1);
            } else if (id == R.id.nav_logs) {
                selectTab(2);
            } else if (id == R.id.nav_settings) {
                selectTab(3);
            }
            return true;
        });
    }

    private void selectTab(int index) {
        currentTab = index;
        tabHome.setVisibility(index == 0 ? View.VISIBLE : View.GONE);
        tabTargets.setVisibility(index == 1 ? View.VISIBLE : View.GONE);
        tabLogs.setVisibility(index == 2 ? View.VISIBLE : View.GONE);
        tabSettings.setVisibility(index == 3 ? View.VISIBLE : View.GONE);
        lastLogsSignature = "";
        if (index == 1) {
            renderPool();
        } else if (index == 2) {
            renderLogs();
        } else if (index == 3) {
            updateSettingsStatus();
            maybeAutoCheckUpdate();
        }
        refreshTick();
    }

    private void setupListeners() {
        btnToggle.setOnClickListener(v -> toggleRelay());
        findViewById(R.id.btn_copy).setOnClickListener(v -> copyAddress());

        // Support / donation card: header expands or collapses, each address copies on tap.
        donateHeader.setOnClickListener(v -> setDonateExpanded(!donateExpanded, true));
        findViewById(R.id.donate_bnb).setOnClickListener(v -> copyText("BNB address", ADDR_BNB));
        findViewById(R.id.donate_tron).setOnClickListener(v -> copyText("TRON address", ADDR_TRON));
        findViewById(R.id.donate_btc).setOnClickListener(v -> copyText("BTC address", ADDR_BTC));
        switchShowDonate.setOnCheckedChangeListener((buttonView, isChecked) -> {
            getUiPrefs().edit().putBoolean(PREF_DONATE_SHOW, isChecked).apply();
            applyDonatePrefs();
        });

        methodGroup.setOnCheckedStateChangeListener((group, checkedIds) -> {
            if (syncingChips || checkedIds.isEmpty()) {
                return;
            }
            int id = checkedIds.get(0);
            String method = id == R.id.chip_shard_max ? "shard-max" : (id == R.id.chip_off ? "off" : "shard");
            Config cfg = engine.config();
            if (method.equals(cfg.METHOD)) {
                return;
            }
            cfg.METHOD = method;
            cfg.save();
            LogBus.info("method set to " + method.toUpperCase(Locale.US));
            if (engine.isRunning() || engine.isStarting()) {
                RelayAndroidService.send(this, RelayAndroidService.ACTION_RESTART);
            }
            refreshTick();
        });

        btnHomeProbe.setOnClickListener(v -> runProbe());
        poolProbeBtn.setOnClickListener(v -> runProbe());
        btnHomeSync.setOnClickListener(v -> runSync());
        poolSyncBtn.setOnClickListener(v -> runSync());
        btnHomeLogs.setOnClickListener(v -> bottomNav.setSelectedItemId(R.id.nav_logs));
        btnAutotest.setOnClickListener(v -> runAutoTest());
        autoDomain.setOnEditorActionListener((v, actionId, event) -> {
            runAutoTest();
            return true;
        });

        btnAddTarget.setOnClickListener(v -> showAddTargetDialog());
        btnResetPool.setOnClickListener(v -> resetTargets());

        btnCopyLogs.setOnClickListener(v -> copyLogs());
        btnClearLogs.setOnClickListener(v -> {
            LogBus.clear();
            lastLogsSignature = "";
            lastPreviewSignature = "";
            renderLogs();
            refreshTick();
        });

        btnSaveSettings.setOnClickListener(v -> saveSettings(false));
        btnOptimalSettings.setOnClickListener(v -> saveSettings(true));

        linkGithub.setOnClickListener(v -> openUrl(Config.REPO_URL));
        linkChannel.setOnClickListener(v -> openUrl(Config.AUTHOR_URL));
        btnCheckUpdate.setOnClickListener(v -> runUpdateCheck());
        settingsUpdateStatus.setOnClickListener(v -> {
            if (checkingUpdate) {
                return;
            }
            if (!lastUpdateUrl.isEmpty()) {
                openUrl(lastUpdateUrl);
            } else {
                runUpdateCheck();
            }
        });
        settingsVersion.setText("SNiBypass " + Config.VERSION + " · Android edition");
    }

    // ------------------------------------------------------------------ github update check
    private void restoreUpdateState() {
        SharedPreferences prefs = getSharedPreferences(UPDATE_PREFS, MODE_PRIVATE);
        lastUpdateCheckAt = prefs.getLong("time", 0L);
        String status = prefs.getString("status", "");
        lastUpdateUrl = prefs.getString("url", "");
        int tone = prefs.getInt("tone", color(R.color.muted));
        if (!status.isEmpty()) {
            settingsUpdateStatus.setText(status);
            settingsUpdateStatus.setTextColor(tone);
        }
    }

    private void maybeAutoCheckUpdate() {
        if (checkingUpdate) {
            return;
        }
        if (lastUpdateCheckAt <= 0L
                || System.currentTimeMillis() - lastUpdateCheckAt > UPDATE_CHECK_INTERVAL_MS) {
            runUpdateCheck();
        }
    }

    private void runUpdateCheck() {
        if (checkingUpdate) {
            return;
        }
        checkingUpdate = true;
        btnCheckUpdate.setEnabled(false);
        btnCheckUpdate.setText("CHECKING…");
        settingsUpdateStatus.setText("Checking GitHub for updates…");
        settingsUpdateStatus.setTextColor(color(R.color.muted));
        settingsUpdateStatus.setClickable(false);
        final String current = Config.VERSION;
        new Thread(() -> {
            UpdateChecker.Result result = null;
            String failure = null;
            try {
                result = UpdateChecker.check(current);
            } catch (RuntimeException e) {
                failure = e.getMessage() == null ? e.toString() : e.getMessage();
            }
            final UpdateChecker.Result checked = result;
            final String error = failure;
            runOnUiThread(() -> {
                checkingUpdate = false;
                if (isFinishing() || isDestroyed()) {
                    return;
                }
                btnCheckUpdate.setEnabled(true);
                btnCheckUpdate.setText("CHECK UPDATE");
                lastUpdateCheckAt = System.currentTimeMillis();
                String status;
                String url = "";
                int tone;
                if (checked != null && checked.ok) {
                    if (checked.updateAvailable) {
                        status = "NEW UPDATE AVAILABLE · v" + checked.latestVersion
                                + "\nTap here to download the update";
                        url = checked.downloadUrl == null ? "" : checked.downloadUrl;
                        tone = color(R.color.green);
                        LogBus.ok("update check: new version v" + checked.latestVersion
                                + " is available (current v" + checked.currentVersion + ")");
                    } else {
                        status = "UP TO DATE · you have the latest version (v" + checked.currentVersion + ")";
                        tone = color(R.color.muted);
                        LogBus.info("update check: you have the latest version (v" + checked.currentVersion + ")");
                    }
                } else {
                    String err = checked != null && !checked.error.isEmpty() ? checked.error
                            : (error == null ? "network error" : error);
                    status = "Check failed · " + err;
                    tone = color(R.color.red);
                    LogBus.warn("update check failed: " + err);
                }
                lastUpdateUrl = url;
                settingsUpdateStatus.setText(status);
                settingsUpdateStatus.setTextColor(tone);
                settingsUpdateStatus.setClickable(!url.isEmpty());
                getSharedPreferences(UPDATE_PREFS, MODE_PRIVATE).edit()
                        .putLong("time", lastUpdateCheckAt)
                        .putString("status", status)
                        .putString("url", url)
                        .putInt("tone", tone)
                        .apply();
            });
        }, "sb-update-check").start();
    }

    // ------------------------------------------------------------------ periodic refresh
    private void refreshTick() {
        RelayService relay = engine.relay();
        RelayService.Snapshot snap = relay.snapshot();
        Config cfg = engine.config();
        boolean running = snap.running;
        boolean starting = engine.isStarting() && !running;
        int state = running ? 2 : (starting ? 1 : 0);
        if (state != lastUiState) {
            lastUiState = state;
            if (state == 1) {
                topStatus.setText("● STARTING");
                topStatus.setTextColor(color(R.color.amber));
                topStatus.setBackgroundResource(R.drawable.bg_status_stopped);
                btnToggle.setEnabled(false);
                btnToggle.setText("STARTING…");
                btnToggle.setIconResource(R.drawable.ic_play);
                btnToggle.setBackgroundTintList(ColorStateList.valueOf(color(R.color.amber)));
                btnToggle.setTextColor(color(R.color.bg));
                btnToggle.setIconTint(ColorStateList.valueOf(color(R.color.bg)));
            } else if (state == 2) {
                topStatus.setText("● RUNNING");
                topStatus.setTextColor(color(R.color.green));
                topStatus.setBackgroundResource(R.drawable.bg_status_running);
                btnToggle.setEnabled(true);
                btnToggle.setText("STOP RELAY");
                btnToggle.setIconResource(R.drawable.ic_stop);
                btnToggle.setBackgroundTintList(ColorStateList.valueOf(color(R.color.red)));
                btnToggle.setTextColor(color(R.color.bg));
                btnToggle.setIconTint(ColorStateList.valueOf(color(R.color.bg)));
            } else {
                topStatus.setText("● STOPPED");
                topStatus.setTextColor(color(R.color.red));
                topStatus.setBackgroundResource(R.drawable.bg_status_stopped);
                btnToggle.setEnabled(true);
                btnToggle.setText("START RELAY");
                btnToggle.setIconResource(R.drawable.ic_play);
                btnToggle.setBackgroundTintList(ColorStateList.valueOf(color(R.color.green)));
                btnToggle.setTextColor(color(R.color.textOnBright));
                btnToggle.setIconTint(ColorStateList.valueOf(color(R.color.textOnBright)));
            }
        }

        int port = running && relay.getLocalPort() > 0 ? relay.getLocalPort() : cfg.LISTEN_PORT;
        setTextIfChanged(homeAddress, cfg.LISTEN_HOST + ":" + port);

        int checkedId = "shard-max".equals(cfg.METHOD) ? R.id.chip_shard_max
                : ("off".equals(cfg.METHOD) ? R.id.chip_off : R.id.chip_shard);
        if (methodGroup.getCheckedChipId() != checkedId) {
            syncingChips = true;
            methodGroup.check(checkedId);
            syncingChips = false;
        }

        setTextIfChanged(statConnections, String.valueOf(snap.connections));
        setTextIfChanged(statActive, String.valueOf(snap.active));
        setTextIfChanged(statShards, String.valueOf(snap.shardChunks));
        setTextIfChanged(statDown, formatBytes(snap.bytesDown));
        setTextIfChanged(statTrafficNote, "DOWN · UP " + formatBytes(snap.bytesUp));

        String targetState;
        if (snap.targetsTested > 0) {
            targetState = snap.targetsHealthy + "/" + snap.targetsTotal + " online";
        } else {
            targetState = snap.targetsTotal + " targets · untested";
        }
        setTextIfChanged(homeTargetsSummary, targetState + " · IP sync " + formatAge(cfg));

        renderHomeTargets(snap.rows);
        renderHomeLog();
        setTextIfChanged(poolSyncInfo, snap.targetsTotal + " targets · IP sync " + formatAge(cfg)
                + " · " + sourceLabel(cfg));

        if (currentTab == 1) {
            renderPool();
        } else if (currentTab == 2) {
            renderLogs();
        } else if (currentTab == 3) {
            updateSettingsStatus();
        }
    }

    private void renderHomeTargets(List<TargetPool.Row> rows) {
        StringBuilder sig = new StringBuilder();
        int limit = Math.min(3, rows.size());
        for (int i = 0; i < limit; i++) {
            TargetPool.Row r = rows.get(i);
            sig.append(r.target).append('|').append(r.status).append('|').append(r.latencyMs).append(';');
        }
        sig.append(rows.size());
        if (sig.toString().equals(lastPreviewSignature)) {
            return;
        }
        lastPreviewSignature = sig.toString();
        homeTargets.removeAllViews();
        LayoutInflater inflater = LayoutInflater.from(this);
        for (int i = 0; i < limit; i++) {
            View row = inflater.inflate(R.layout.item_target, homeTargets, false);
            bindTargetRow(row, rows.get(i), false, null);
            homeTargets.addView(row);
        }
        if (rows.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("No targets configured — open TARGETS to add one.");
            empty.setTextColor(color(R.color.muted));
            empty.setTextSize(11f);
            homeTargets.addView(empty);
        } else if (rows.size() > limit) {
            TextView more = new TextView(this);
            more.setText("… +" + (rows.size() - limit) + " more target(s) — manage in TARGETS");
            more.setTextColor(color(R.color.dim));
            more.setTextSize(10.5f);
            int pad = dp(6);
            more.setPadding(0, pad, 0, 0);
            homeTargets.addView(more);
        }
    }

    private void renderPool() {
        List<TargetPool.Row> rows = engine.pool().rows();
        StringBuilder sig = new StringBuilder();
        sig.append(rows.size()).append(':');
        for (TargetPool.Row r : rows) {
            sig.append(r.target).append('|').append(r.status).append('|').append(r.latencyMs)
                    .append('|').append(r.fails).append(';');
        }
        String signature = sig.toString();
        if (signature.equals(lastPoolSignature)) {
            return;
        }
        lastPoolSignature = signature;
        poolList.removeAllViews();
        LayoutInflater inflater = LayoutInflater.from(this);
        for (TargetPool.Row row : rows) {
            View view = inflater.inflate(R.layout.item_target, poolList, false);
            bindTargetRow(view, row, true, () -> removeTarget(row.target));
            poolList.addView(view);
        }
        if (rows.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("No targets. Add one or sync IP.");
            empty.setTextColor(color(R.color.muted));
            empty.setTextSize(12f);
            poolList.addView(empty);
        }
    }

    private void bindTargetRow(View view, TargetPool.Row row, boolean removable, Runnable onRemove) {
        TextView dot = view.findViewById(R.id.target_dot);
        TextView name = view.findViewById(R.id.target_name);
        TextView status = view.findViewById(R.id.target_status);
        TextView latency = view.findViewById(R.id.target_latency);
        ImageButton remove = view.findViewById(R.id.target_remove);

        @ColorRes int dotColor;
        if ("online".equals(row.status)) {
            dotColor = R.color.green;
        } else if (row.status.startsWith("cool")) {
            dotColor = R.color.amber;
        } else if ("offline".equals(row.status)) {
            dotColor = R.color.red;
        } else {
            dotColor = R.color.dim;
        }
        dot.setTextColor(color(dotColor));
        name.setText(row.target);
        String st = row.status;
        if (row.fails > 0) {
            st = st + " · fails " + row.fails;
        }
        status.setText(st);
        if (row.latencyMs != null) {
            latency.setText(String.format(Locale.US, "%.0f ms", row.latencyMs));
            latency.setTextColor("online".equals(row.status) ? color(R.color.primary) : color(R.color.muted));
        } else {
            latency.setText("-");
            latency.setTextColor(color(R.color.dim));
        }
        if (removable) {
            remove.setVisibility(View.VISIBLE);
            remove.setOnClickListener(v -> {
                if (onRemove != null) {
                    onRemove.run();
                }
            });
        } else {
            remove.setVisibility(View.GONE);
        }
    }

    private void renderHomeLog() {
        List<LogBus.Entry> entries = LogBus.snapshot();
        int from = Math.max(0, entries.size() - 7);
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < entries.size(); i++) {
            LogBus.Entry e = entries.get(i);
            if (sb.length() > 0) {
                sb.append('\n');
            }
            sb.append(e.stamp()).append(' ');
            sb.append(e.level.toUpperCase(Locale.US)).append(' ');
            sb.append(e.message);
        }
        homeLog.setText(sb.length() == 0 ? "waiting for events..." : sb.toString());
    }

    private void renderLogs() {
        List<LogBus.Entry> entries = LogBus.snapshot();
        String signature = entries.size() + ":" + (entries.isEmpty() ? 0L : entries.get(entries.size() - 1).time);
        if (signature.equals(lastLogsSignature)) {
            return;
        }
        lastLogsSignature = signature;
        if (entries.isEmpty()) {
            logsText.setText("waiting for events...");
            logsText.setTextColor(color(R.color.muted));
            return;
        }
        SpannableStringBuilder sb = new SpannableStringBuilder();
        for (LogBus.Entry e : entries) {
            int start = sb.length();
            sb.append(e.stamp());
            sb.setSpan(new ForegroundColorSpan(color(R.color.dim)), start, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            sb.append("  ");
            int levelStart = sb.length();
            String tag = String.format(Locale.US, "%-5s", e.level.toUpperCase(Locale.US));
            sb.append(tag);
            @ColorRes int levelColor;
            if ("ok".equals(e.level)) {
                levelColor = R.color.green;
            } else if ("warn".equals(e.level)) {
                levelColor = R.color.amber;
            } else if ("error".equals(e.level)) {
                levelColor = R.color.red;
            } else if ("debug".equals(e.level)) {
                levelColor = R.color.dim;
            } else {
                levelColor = R.color.primary;
            }
            sb.setSpan(new ForegroundColorSpan(color(levelColor)), levelStart, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            sb.setSpan(new StyleSpan(Typeface.BOLD), levelStart, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            sb.append(' ');
            int msgStart = sb.length();
            sb.append(e.message);
            sb.setSpan(new ForegroundColorSpan(color("debug".equals(e.level) ? R.color.muted : R.color.text)),
                    msgStart, sb.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            sb.append('\n');
        }
        logsText.setText(sb);
        logsText.setTextColor(color(R.color.text));
        logsScroll.post(() -> logsScroll.fullScroll(View.FOCUS_DOWN));
    }

    // ------------------------------------------------------------------ relay actions
    private void toggleRelay() {
        if (engine.isRunning()) {
            RelayAndroidService.send(this, RelayAndroidService.ACTION_STOP);
            LogBus.info("stopping relay...");
            refreshTick();
            return;
        }
        if (engine.isStarting()) {
            return;
        }
        RelayAndroidService.send(this, RelayAndroidService.ACTION_START);
        LogBus.info("starting relay...");
        refreshTick();
    }

    private void copyAddress() {
        String text = homeAddress.getText().toString();
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText("SNiBypass relay", text));
            snack("Copied " + text);
        }
    }

    // ------------------------------------------------------------------ support / donations
    private SharedPreferences getUiPrefs() {
        return getSharedPreferences(UI_PREFS, MODE_PRIVATE);
    }

    private void applyDonatePrefs() {
        boolean show = getUiPrefs().getBoolean(PREF_DONATE_SHOW, true);
        donateCard.setVisibility(show ? View.VISIBLE : View.GONE);
        donateBody.setVisibility(donateExpanded ? View.VISIBLE : View.GONE);
        donateChevron.setRotation(donateExpanded ? 180f : 0f);
        donateSubtitle.setText(donateExpanded
                ? "Donate with crypto · tap an address to copy"
                : "Donate with crypto · tap to view BNB, TRON & BTC addresses");
    }

    private void setDonateExpanded(boolean expanded, boolean persist) {
        donateExpanded = expanded;
        if (persist) {
            getUiPrefs().edit().putBoolean(PREF_DONATE_EXPANDED, expanded).apply();
        }
        applyDonatePrefs();
    }

    /** Copies {@code text} to the clipboard and confirms it with a snackbar. */
    private void copyText(String label, String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) {
            snack("Clipboard unavailable");
            return;
        }
        cm.setPrimaryClip(ClipData.newPlainText(label, text));
        snack(label + " copied");
    }

    private void copyLogs() {
        List<LogBus.Entry> entries = LogBus.snapshot();
        if (entries.isEmpty()) {
            snack("Log is empty");
            return;
        }
        StringBuilder sb = new StringBuilder();
        for (LogBus.Entry e : entries) {
            sb.append(e.stamp()).append("  ")
                    .append(String.format(Locale.US, "%-5s", e.level.toUpperCase(Locale.US)))
                    .append(' ').append(e.message).append('\n');
        }
        copyText("Log", sb.toString().trim());
    }

    private void runProbe() {
        if (busyProbe) {
            return;
        }
        busyProbe = true;
        updateProbeButtons();
        final Config cfg = engine.config();
        final TargetPool pool = engine.pool();
        new Thread(() -> {
            try {
                List<TargetPool.Row> rows = pool.probeAll(cfg.PROBE_TIMEOUT, 12, false);
                int online = 0;
                for (TargetPool.Row r : rows) {
                    if ("online".equals(r.status)) {
                        online++;
                    }
                }
                LogBus.info("probe: " + online + "/" + rows.size() + " target(s) online");
            } catch (RuntimeException e) {
                LogBus.warn("probe failed: " + e.getMessage());
            }
            runOnUiThread(() -> {
                busyProbe = false;
                updateProbeButtons();
                refreshTick();
            });
        }, "sb-ui-probe").start();
    }

    private void updateProbeButtons() {
        String label = busyProbe ? "PROBING…" : "PROBE";
        btnHomeProbe.setText(label);
        poolProbeBtn.setText(busyProbe ? "PROBING…" : "PROBE ALL");
        btnHomeProbe.setAlpha(busyProbe ? 0.5f : 1f);
        poolProbeBtn.setAlpha(busyProbe ? 0.5f : 1f);
    }

    private void runSync() {
        if (busySync) {
            return;
        }
        busySync = true;
        updateSyncButtons();
        final Config cfg = engine.config();
        final TargetPool pool = engine.pool();
        new Thread(() -> {
            Updater.UpdateReport report = null;
            String failure = null;
            try {
                report = Updater.runUpdate(cfg, pool, null, null, null, null, true,
                        message -> LogBus.info("update: " + message.trim()));
            } catch (RuntimeException e) {
                failure = e.getMessage() == null ? e.toString() : e.getMessage();
            }
            final Updater.UpdateReport result = report;
            final String error = failure;
            runOnUiThread(() -> {
                busySync = false;
                updateSyncButtons();
                if (result != null && result.ok) {
                    snack("IP sync OK · saved " + result.targets.size() + " target(s)");
                } else {
                    String msg = error;
                    if (msg == null && result != null && !result.errors.isEmpty()) {
                        msg = result.errors.get(0);
                    }
                    if (msg == null) {
                        msg = "no usable targets found";
                    }
                    snack("Sync failed: " + msg);
                }
                refreshTick();
            });
        }, "sb-ui-sync").start();
    }

    private void updateSyncButtons() {
        btnHomeSync.setText(busySync ? "SYNCING…" : "SYNC");
        poolSyncBtn.setText(busySync ? "SYNCING…" : "SYNC IP");
        btnHomeSync.setAlpha(busySync ? 0.5f : 1f);
        poolSyncBtn.setAlpha(busySync ? 0.5f : 1f);
    }

    private void runAutoTest() {
        if (busyAutotest) {
            return;
        }
        String raw = autoDomain.getText() == null ? "" : autoDomain.getText().toString().trim();
        if (raw.startsWith("https://")) {
            raw = raw.substring(8);
        } else if (raw.startsWith("http://")) {
            raw = raw.substring(7);
        }
        int slash = raw.indexOf('/');
        if (slash >= 0) {
            raw = raw.substring(0, slash);
        }
        raw = raw.trim().toLowerCase(Locale.US);
        if (raw.isEmpty() || raw.contains(" ")) {
            snack("Enter a valid domain, e.g. www.google.com");
            return;
        }
        final String domain = raw;
        busyAutotest = true;
        btnAutotest.setEnabled(false);
        btnAutotest.setText("…");
        autotestResult.setText("Resolving " + domain + " over DoH...");
        final Config cfg = engine.config();
        new Thread(() -> {
            StringBuilder lines = new StringBuilder();
            try {
                Tester.ResolveResult resolved = Tester.resolve(domain, 6.0);
                if (resolved.ip == null) {
                    lines.append("FAIL  resolve  ").append(resolved.note);
                } else {
                    lines.append("target ").append(resolved.ip).append(":443  (").append(resolved.note).append(")\n");
                    for (String method : Config.METHODS) {
                        Tester.TestResult r = Tester.testMethod(cfg, method, domain, resolved.ip, 443, 8.0, "/");
                        lines.append(r.line());
                        if (r.shards > 0) {
                            lines.append("  ·  ").append(r.shards).append(" frag");
                        }
                        lines.append('\n');
                        final String partial = lines.toString();
                        runOnUiThread(() -> {
                            if (!isFinishing()) {
                                autotestResult.setText(partial);
                            }
                        });
                    }
                    LogBus.info("auto-test " + domain + " done");
                }
            } catch (RuntimeException e) {
                lines.append("FAIL  ").append(e.getMessage() == null ? e.toString() : e.getMessage());
            }
            final String finalText = lines.toString();
            runOnUiThread(() -> {
                busyAutotest = false;
                btnAutotest.setEnabled(true);
                btnAutotest.setText("RUN");
                autotestResult.setText(finalText);
                refreshTick();
            });
        }, "sb-ui-autotest").start();
    }

    private void removeTarget(String key) {
        Config cfg = engine.config();
        if (cfg.TARGET_IPS.size() <= 1) {
            snack("At least one target is required");
            return;
        }
        boolean removed = cfg.TARGET_IPS.remove(key);
        if (!removed) {
            // try matching by ip (target list may include default port differences)
            String ip = key.contains(":") ? key.substring(0, key.indexOf(':')) : key;
            for (int i = 0; i < cfg.TARGET_IPS.size(); i++) {
                if (cfg.TARGET_IPS.get(i).startsWith(ip + ":")) {
                    cfg.TARGET_IPS.remove(i);
                    removed = true;
                    break;
                }
            }
        }
        if (removed) {
            cfg.normalize();
            cfg.save();
            engine.refreshPool();
            LogBus.info("target removed: " + key);
            snack("Target removed");
            lastPreviewSignature = "";
            refreshTick();
        }
    }

    private void showAddTargetDialog() {
        Config cfg = engine.config();
        EditText input = new EditText(this);
        input.setHint("1.2.3.4  or  1.2.3.4:443");
        input.setSingleLine(true);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        input.setTypeface(ResourcesCompat.getFont(this, R.font.jetbrains_mono));
        input.setTextColor(color(R.color.text));
        input.setHintTextColor(color(R.color.dim));
        FrameLayout wrap = new FrameLayout(this);
        int pad = dp(20);
        wrap.setPadding(pad, dp(8), pad, 0);
        wrap.addView(input);
        new AlertDialog.Builder(this)
                .setTitle("Add target")
                .setView(wrap)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Add", (dialog, which) -> {
                    String text = input.getText() == null ? "" : input.getText().toString().trim();
                    String ep = Config.normEndpoint(text, cfg.TARGET_PORT);
                    if (ep == null) {
                        snack("Invalid IPv4 endpoint: " + text);
                        return;
                    }
                    if (cfg.TARGET_IPS.contains(ep)) {
                        snack("Target already exists: " + ep);
                        return;
                    }
                    cfg.TARGET_IPS.add(ep);
                    cfg.normalize();
                    cfg.save();
                    engine.refreshPool();
                    LogBus.info("target added: " + ep);
                    lastPreviewSignature = "";
                    refreshTick();
                })
                .show();
    }

    private void resetTargets() {
        Config cfg = engine.config();
        cfg.TARGET_IPS = new ArrayList<>(Arrays.asList(Config.DEFAULT_TARGET_IPS));
        cfg.normalize();
        cfg.save();
        engine.refreshPool();
        LogBus.ok("targets reset to built-in defaults");
        snack("Targets reset to built-in defaults");
        lastPreviewSignature = "";
        refreshTick();
    }

    // ------------------------------------------------------------------ settings
    private void loadSettings() {
        Config cfg = engine.config();
        inputPort.setText(String.valueOf(cfg.LISTEN_PORT));
        inputConnectTimeout.setText(trimNumber(cfg.CONNECT_TIMEOUT));
        inputChunkMin.setText(String.valueOf(cfg.SHARD_CHUNK_MIN));
        inputChunkMax.setText(String.valueOf(cfg.SHARD_CHUNK_MAX));
        inputDelayMin.setText(trimNumber(cfg.SHARD_DELAY_MIN_MS));
        inputDelayMax.setText(trimNumber(cfg.SHARD_DELAY_MAX_MS));
        inputRetries.setText(String.valueOf(cfg.CONNECT_RETRIES));
        inputProbeTimeout.setText(trimNumber(cfg.PROBE_TIMEOUT));
        inputHealthInterval.setText(String.valueOf(cfg.HEALTH_INTERVAL));
        inputCooldown.setText(String.valueOf(cfg.COOLDOWN_SECONDS));
        inputMaxConns.setText(String.valueOf(cfg.MAX_CONNECTIONS));
        inputUpdateMax.setText(String.valueOf(cfg.UPDATE_MAX));
        inputUpdateAge.setText(trimNumber(cfg.UPDATE_MAX_AGE_HOURS));
        switchAutoUpdate.setChecked(cfg.AUTO_UPDATE_ON_START);
        switchUpdateVerify.setChecked(cfg.UPDATE_VERIFY);
        switchKeepAwake.setChecked(cfg.KEEP_CPU_AWAKE);
        SharedPreferences ui = getUiPrefs();
        switchShowDonate.setChecked(ui.getBoolean(PREF_DONATE_SHOW, true));
        donateExpanded = ui.getBoolean(PREF_DONATE_EXPANDED, true);
        applyDonatePrefs();
        updateSettingsStatus();
    }

    private void updateSettingsStatus() {
        Config cfg = engine.config();
        Map<String, Object> diffs = cfg.optimalDiffs();
        if (diffs.isEmpty()) {
            settingsStatus.setText("All " + Config.OPTIMAL_SETTINGS.size() + " tunable settings match the optimal profile.");
            settingsStatus.setTextColor(color(R.color.green));
        } else {
            settingsStatus.setText(diffs.size() + " setting(s) differ from the optimal profile — tap RESET TO OPTIMAL to restore.");
            settingsStatus.setTextColor(color(R.color.amber));
        }
    }

    private void saveSettings(boolean optimal) {
        Config cfg = engine.config();
        try {
            if (optimal) {
                cfg.applyOptimal();
            } else {
                int port = parseInt(inputPort, "Listen port", 1, 65535);
                double connectTimeout = parseDouble(inputConnectTimeout, "Connect timeout", 0.5, 60.0);
                int chunkMin = parseInt(inputChunkMin, "Chunk min", 1, 64);
                int chunkMax = parseInt(inputChunkMax, "Chunk max", 1, 64);
                double delayMin = parseDouble(inputDelayMin, "Delay min", 0.0, 200.0);
                double delayMax = parseDouble(inputDelayMax, "Delay max", 0.0, 200.0);
                int retries = parseInt(inputRetries, "Failover attempts", 1, 10);
                double probeTimeout = parseDouble(inputProbeTimeout, "Probe timeout", 0.3, 15.0);
                int health = parseInt(inputHealthInterval, "Health interval", 0, 3600);
                int cooldown = parseInt(inputCooldown, "Failed-IP cooldown", 0, 3600);
                int maxConns = parseInt(inputMaxConns, "Max connections", 8, 4096);
                int updateMax = parseInt(inputUpdateMax, "Update max IPs", 1, 64);
                double updateAge = parseDouble(inputUpdateAge, "Auto-update max age", 0.0, 720.0);

                cfg.LISTEN_PORT = port;
                cfg.CONNECT_TIMEOUT = connectTimeout;
                cfg.SHARD_CHUNK_MIN = chunkMin;
                cfg.SHARD_CHUNK_MAX = Math.max(chunkMin, chunkMax);
                cfg.SHARD_DELAY_MIN_MS = delayMin;
                cfg.SHARD_DELAY_MAX_MS = Math.max(delayMin, delayMax);
                cfg.CONNECT_RETRIES = retries;
                cfg.PROBE_TIMEOUT = probeTimeout;
                cfg.HEALTH_INTERVAL = health;
                cfg.COOLDOWN_SECONDS = cooldown;
                cfg.MAX_CONNECTIONS = maxConns;
                cfg.UPDATE_MAX = updateMax;
                cfg.UPDATE_MAX_AGE_HOURS = updateAge;
                cfg.AUTO_UPDATE_ON_START = switchAutoUpdate.isChecked();
                cfg.UPDATE_VERIFY = switchUpdateVerify.isChecked();
                cfg.KEEP_CPU_AWAKE = switchKeepAwake.isChecked();
                cfg.normalize();
            }
            cfg.save();
            LogBus.setMinLevel(cfg.LOG_LEVEL);
            boolean wasRunning = engine.isRunning() || engine.isStarting();
            if (optimal) {
                LogBus.ok("optimal profile applied");
            } else {
                LogBus.ok("settings saved");
            }
            loadSettings();
            if (wasRunning) {
                RelayAndroidService.send(this, RelayAndroidService.ACTION_RESTART);
            }
            lastPreviewSignature = "";
            refreshTick();
            snack(optimal ? "Optimal profile applied" + (wasRunning ? " · relay restarting" : "")
                    : "Settings saved" + (wasRunning ? " · relay restarting" : ""));
        } catch (IllegalArgumentException e) {
            snack(e.getMessage());
        }
    }

    private int parseInt(EditText input, String name, int min, int max) {
        String text = input.getText() == null ? "" : input.getText().toString().trim();
        int value;
        try {
            value = Integer.parseInt(text);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(name + ": enter a whole number");
        }
        if (value < min || value > max) {
            throw new IllegalArgumentException(name + ": must be " + min + "…" + max);
        }
        return value;
    }

    private double parseDouble(EditText input, String name, double min, double max) {
        String text = input.getText() == null ? "" : input.getText().toString().trim();
        double value;
        try {
            value = Double.parseDouble(text);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(name + ": enter a number");
        }
        if (Double.isNaN(value) || value < min || value > max) {
            throw new IllegalArgumentException(name + ": must be " + trimNumber(min) + "…" + trimNumber(max));
        }
        return value;
    }

    // ------------------------------------------------------------------ misc helpers
    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33
                && ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 77);
        }
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (RuntimeException e) {
            snack("No browser available");
        }
    }

    private void snack(String message) {
        Snackbar.make(bottomNav, message, Snackbar.LENGTH_LONG).show();
    }

    private int color(@ColorRes int res) {
        return ContextCompat.getColor(this, res);
    }

    private static void setTextIfChanged(TextView view, String text) {
        CharSequence current = view.getText();
        if (current == null || !current.toString().equals(text)) {
            view.setText(text);
        }
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private static String trimNumber(double value) {
        if (value == Math.rint(value)) {
            return String.valueOf((long) value);
        }
        String s = String.format(Locale.US, "%.3f", value);
        while (s.endsWith("0")) {
            s = s.substring(0, s.length() - 1);
        }
        if (s.endsWith(".")) {
            s = s.substring(0, s.length() - 1);
        }
        return s;
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        double kb = bytes / 1024.0;
        if (kb < 1024) {
            return String.format(Locale.US, "%.1f KB", kb);
        }
        double mb = kb / 1024.0;
        if (mb < 1024) {
            return String.format(Locale.US, "%.1f MB", mb);
        }
        return String.format(Locale.US, "%.2f GB", mb / 1024.0);
    }

    private String formatAge(Config cfg) {
        double hours = cfg.updateAgeHours();
        if (hours < 0) {
            return "never";
        }
        if (hours < 1.0 / 60.0) {
            return "just now";
        }
        if (hours < 1.0) {
            return Math.max(1, (int) Math.round(hours * 60.0)) + "m ago";
        }
        if (hours < 48.0) {
            return String.format(Locale.US, "%.0fh ago", hours);
        }
        return String.format(Locale.US, "%.0fd ago", hours / 24.0);
    }

    private String sourceLabel(Config cfg) {
        if (cfg.UPDATE_SOURCES == null || cfg.UPDATE_SOURCES.isEmpty()) {
            return "no source";
        }
        String src = cfg.UPDATE_SOURCES.get(0);
        try {
            Uri uri = Uri.parse(src);
            String host = uri.getHost();
            return host == null ? src : host;
        } catch (RuntimeException e) {
            return src;
        }
    }
}
