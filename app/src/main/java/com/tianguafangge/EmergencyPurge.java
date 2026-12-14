/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.widget.Toast;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Emergency background purge: ten volume-down presses within 1.5 seconds.
 *
 * Protected identities stay alive: this app, the standalone ADB keeper,
 * Shizuku/Stellar, Magisk/KernelSU/LSPosed managers and their daemons.
 */
public final class EmergencyPurge {

    private static final String TAG = "TFJ-Emergency";
    private static final String CHANNEL = "guard_alerts";
    private static final long DEDUPE_MS = 5000L;

    private static final Handler main = new Handler(Looper.getMainLooper());
    private static final AtomicBoolean running = new AtomicBoolean(false);
    private static volatile long lastTriggerAt;

    private EmergencyPurge() {}

    public static boolean trigger(final Context context, String source) {
        if (context == null) return false;
        long now = System.currentTimeMillis();
        synchronized (EmergencyPurge.class) {
            if (running.get() || now - lastTriggerAt < DEDUPE_MS) {
                return false;
            }
            lastTriggerAt = now;
            running.set(true);
        }
        final Context app = context.getApplicationContext();
        Log.w(TAG, "emergency purge triggered by " + source);
        new Thread(new Runnable() {
            @Override
            public void run() {
                PrivilegedExecutor.Result result = SystemMonitor.purgeBackground(app);
                if (!result.success) {
                    result = PrivilegedExecutor.run("am kill-all");
                }
                running.set(false);
                final String text = result.success
                    ? "后台进程已紧急清理，关键进程已保护"
                    : "清理失败，请检查 Shizuku 或 root 授权";
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        Toast.makeText(app, text, Toast.LENGTH_LONG).show();
                    }
                });
                notifyResult(app, text, result.mode);
            }
        }, "tfj-emergency-purge").start();
        return true;
    }

    private static void notifyResult(Context context, String text, String mode) {
        NotificationManager manager =
            (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(new NotificationChannel(
                CHANNEL,
                "脚本运行拦截",
                NotificationManager.IMPORTANCE_HIGH
            ));
        }
        Intent intent = new Intent(context, MainActivity.class)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pending = PendingIntent.getActivity(
            context,
            9201,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
        Notification.Builder builder;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            builder = new Notification.Builder(context, CHANNEL);
        } else {
            builder = new Notification.Builder(context);
        }
        builder.setContentTitle("紧急清后台")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentIntent(pending)
            .setAutoCancel(true);
        manager.notify(9201, builder.build());
    }
}
