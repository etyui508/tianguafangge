/* SPDX-License-Identifier: MIT */

package com.tianguafangge;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;
import android.util.Log;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class GuardService extends Service {
    private static final String TAG = "TFJ-RuntimeGuard";
    public static final String ACTION_STOP = "com.tianguafangge.action.STOP_GUARD";
    private static final String EXTRA_TICKET = "ticket";
    private static final AtomicInteger GENERATION = new AtomicInteger();
    private static volatile boolean active;
    private volatile boolean isRunning = false;
    private Thread scanThread;
    private static final long SCAN_INTERVAL_MS = 150L;
    private long lastPrivilegeWarningAt;
    private long lastListingWarningAt;
    private boolean notifiedRoot;

    @Override
    public void onCreate() {
        super.onCreate();
        Log.i(TAG, "GuardService onCreate");
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel("guard", "防护服务", NotificationManager.IMPORTANCE_HIGH);
            getSystemService(NotificationManager.class).createNotificationChannel(channel);
            NotificationChannel alertChannel = new NotificationChannel(
                "guard_alerts",
                "脚本运行拦截",
                NotificationManager.IMPORTANCE_HIGH
            );
            getSystemService(NotificationManager.class).createNotificationChannel(alertChannel);
            Notification notification = new Notification.Builder(this, "guard")
                    .setContentTitle("甜瓜防护助手运行中")
                    .setContentText("正在监控脚本运行")
                    .setSmallIcon(android.R.drawable.ic_dialog_alert)
                    .build();
            startForeground(1, notification);
        }
    }

    public static void requestStop(android.content.Context context) {
        active = false;
        if (context == null) return;
        int ticket = GENERATION.incrementAndGet();
        Intent intent = new Intent(context, GuardService.class);
        intent.setAction(ACTION_STOP);
        intent.putExtra(EXTRA_TICKET, ticket);
        try {
            context.startService(intent);
        } catch (Throwable error) {
            Log.w(TAG, "requestStop failed", error);
        }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            beginShutdown(intent.getIntExtra(EXTRA_TICKET, GENERATION.get()));
            return START_NOT_STICKY;
        }
        Log.i(TAG, "GuardService onStart running=" + isRunning
            + " privileged=" + PrivilegedExecutor.canExecute());
        GENERATION.incrementAndGet();
        active = true;
        showRunningNotification(
            PrivilegedExecutor.canExecute()
                ? "脚本先暂停审核；危险时弹窗决定放行或拦截"
                : "仅本地静态防护；启用 Shizuku/root 后可监控脚本进程"
        );
        MtShellHook.start();
        ScriptGate.setActive(true);
        startScanLoopIfNeeded();
        // 后台守护进程同时挂上音量键监听（需要 Shizuku 授权）
        InputKeyWatcher.start(this);
        return START_STICKY;
    }

    private void beginShutdown(final int ticket) {
        if (ticket != GENERATION.get()) return;
        active = false;
        isRunning = false;
        if (scanThread != null) {
            scanThread.interrupt();
            scanThread = null;
        }
        ScriptGate.setActive(false);
        MtShellHook.disarm();
        try {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } catch (Throwable ignored) {
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    if (ticket != GENERATION.get()) return;
                    MtShellHook.release();
                } catch (Throwable error) {
                    Log.e(TAG, "guard release failed", error);
                } finally {
                    if (ticket == GENERATION.get()) {
                        stopSelf();
                    }
                }
            }
        }, "tfj-guard-stop").start();
    }

    private synchronized void startScanLoopIfNeeded() {
        if (isRunning && scanThread != null && scanThread.isAlive()) return;
        isRunning = true;
        scanThread = new Thread(new Runnable() {
            @Override
            public void run() {
                Log.i(TAG, "runtime scan thread started");
                while (isRunning) {
                    try {
                        scanProcesses();
                        scanMagiskModules();
                    } catch (Throwable t) {
                        Log.e(TAG, "runtime scan loop failed", t);
                    }
                    try {
                        Thread.sleep(SCAN_INTERVAL_MS);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
                Log.i(TAG, "runtime scan thread stopped");
            }
        }, "tfj-runtime-guard-loop");
        scanThread.setDaemon(true);
        scanThread.start();
    }

    private void scanProcesses() {
        MtShellHook.pulse(this);
        if (!notifiedRoot && (MtShellHook.isMounted() || RootShell.peekGranted())) {
            notifiedRoot = true;
            updateNotification("已接上 root。脚本先暂停审核；危险时弹窗决定放行或拦截");
        }
        if (!PrivilegedExecutor.canExecute()) {
            long now = System.currentTimeMillis();
            if (now - lastPrivilegeWarningAt > 30000L) {
                lastPrivilegeWarningAt = now;
                Log.w(TAG, "runtime scan paused: no privileged channel");
            }
            return;
        }
        PrivilegedExecutor.Result listing = PrivilegedExecutor.run(
            "ps -Aww -o PID,PPID,NAME,ARGS 2>/dev/null",
            3000L
        );
        if (listing.output.isEmpty()) {
            long now = System.currentTimeMillis();
            if (now - lastListingWarningAt > 30000L) {
                lastListingWarningAt = now;
                Log.w(TAG, "runtime process listing failed: success="
                    + listing.success + " output=" + listing.output);
            }
            return;
        }
        if (!listing.success) {
            long now = System.currentTimeMillis();
            if (now - lastListingWarningAt > 30000L) {
                lastListingWarningAt = now;
                Log.w(TAG, "runtime process listing exited abnormally, parsing partial output: "
                    + listing.output);
            }
        }

        String[] lines = listing.output.split("\n");
        for (String line : lines) {
            if (line.startsWith("[OK]") || line.startsWith("[ERROR]")
                || line.startsWith("[DENIED]") || line.startsWith("[BLOCKED]")) {
                continue;
            }
            RuntimeScriptGuard.ProcessLine process = RuntimeScriptGuard.parseProcessLine(line);
            if (process == null || process.pid <= 1 || process.pid == android.os.Process.myPid()) {
                continue;
            }
            if (!RuntimeScriptGuard.shouldInspectProcess(process.args)) continue;
            if (RandomPackageInstaller.isOwnStagingCommand(process.args)) continue;
            if (RuntimeInterceptionManager.recentlyAllowedLaunch(process.args)) continue;
            List<String> paths = RuntimeScriptGuard.extractScriptPaths(process.args);
            boolean reviewedFile = false;
            for (String path : paths) {
                if (!RuntimeScriptGuard.isUserScriptPath(path)) continue;
                if (RuntimeInterceptionManager.recentlyAllowedLaunch(path)) continue;
                reviewedFile = true;
                RuntimeInterceptionManager.review(this, process, path);
            }
            if (!reviewedFile && RuntimeScriptGuard.isInlineDanger(process.args)) {
                RuntimeInterceptionManager.reviewInline(this, process, process.args);
            }
        }
    }

    private void scanMagiskModules() {
        File moduleRoot = new File("/data/adb/modules");
        if (!moduleRoot.exists()) return;
        
        File[] modules = moduleRoot.listFiles();
        if (modules == null) return;

        for (File module : modules) {
            if (!module.isDirectory()) continue;
            String[] scripts = {"post-fs-data.sh", "service.sh", "customize.sh", "uninstall.sh"};
            
            for (String script : scripts) {
                File file = new File(module, script);
                if (file.exists()) {
                    try {
                        BufferedReader br = new BufferedReader(new FileReader(file));
                        String line;
                        while ((line = br.readLine()) != null) {
                            if (checkPattern(line)) {
                                sendAlert("发现可疑脚本！", "模块：" + module.getName() + "\n内容：" + line);
                            }
                        }
                        br.close();
                    } catch (Exception e) {
                        // 忽略权限错误
                    }
                }
            }
        }
    }

    private boolean checkPattern(String text) {
        return VirusRules.containsDanger(text);
    }

    private void sendAlert(String title, String content) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder = new Notification.Builder(this, "guard");
        } else {
            builder = new Notification.Builder(this);
        }
        builder.setContentTitle(title)
               .setContentText(content)
               .setSmallIcon(android.R.drawable.stat_sys_warning)
               .setStyle(new Notification.BigTextStyle().bigText(content));
               
        nm.notify((int) System.currentTimeMillis(), builder.build());
    }

    private void showRunningNotification(String text) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification notification = new Notification.Builder(this, "guard")
                .setContentTitle("甜瓜防护助手运行中")
                .setContentText(text)
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setOngoing(true)
                .build();
            startForeground(1, notification);
            return;
        }
        updateNotification(text);
    }

    private void updateNotification(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder = new Notification.Builder(this, "guard");
        } else {
            builder = new Notification.Builder(this);
        }
        builder.setContentTitle("甜瓜防护助手运行中")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setOngoing(true);
        nm.notify(1, builder.build());
    }

    public static boolean isActive() {
        return active;
    }

    @Override
    public void onDestroy() {
        active = false;
        isRunning = false;
        if (scanThread != null) {
            scanThread.interrupt();
            scanThread = null;
        }
        ScriptGate.setActive(false);
        MtShellHook.disarm();
        try {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } catch (Throwable ignored) {
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
