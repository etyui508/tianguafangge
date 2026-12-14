/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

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

public class GuardService extends Service {
    private static final String TAG = "TFJ-RuntimeGuard";
    private volatile boolean isRunning = false;
    private Thread scanThread;
    private static final long SCAN_INTERVAL_MS = 150L;
    private long lastPrivilegeWarningAt;
    private long lastListingWarningAt;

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

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        Log.i(TAG, "GuardService onStart running=" + isRunning
            + " privileged=" + PrivilegedExecutor.canExecute());
        startScanLoopIfNeeded();
        // 后台守护进程同时挂上音量键监听（需要 Shizuku 授权）
        InputKeyWatcher.start(this);
        updateNotification(
            PrivilegedExecutor.canExecute()
                ? "脚本先暂停审核；危险时弹窗决定放行或拦截"
                : "仅本地静态防护；启用 Shizuku/root 后可监控脚本进程"
        );
        return START_STICKY;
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
        if (!PrivilegedExecutor.canExecute()) {
            long now = System.currentTimeMillis();
            if (now - lastPrivilegeWarningAt > 30000L) {
                lastPrivilegeWarningAt = now;
                Log.w(TAG, "runtime scan paused: no privileged channel");
            }
            return;
        }
        PrivilegedExecutor.Result listing = PrivilegedExecutor.run(
            "ps -A -o PID,PPID,NAME,ARGS 2>/dev/null"
                + " | grep -E '\\.(sh|bash|zsh|js|mjs|cjs|lua|py|ps1|vbs|php|pl|rb|bat|cmd|au3)([[:space:]]|$)|"
                + "(^|[[:space:]])(sh|bash|dash|zsh)([[:space:]]|$)'",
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
            RuntimeScriptGuard.ProcessLine process = RuntimeScriptGuard.parseProcessLine(line);
            if (process == null || process.pid <= 1 || process.pid == android.os.Process.myPid()) {
                continue;
            }
            if (RandomPackageInstaller.isOwnStagingCommand(process.args)) {
                continue;
            }
            List<String> paths = RuntimeScriptGuard.extractScriptPaths(process.args);
            if (!paths.isEmpty()) {
                for (String path : paths) {
                    RuntimeInterceptionManager.review(this, process, path);
                }
            } else if (RuntimeScriptGuard.isInlineDanger(process.args)) {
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

    @Override
    public void onDestroy() {
        isRunning = false;
        if (scanThread != null) {
            scanThread.interrupt();
            scanThread = null;
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
