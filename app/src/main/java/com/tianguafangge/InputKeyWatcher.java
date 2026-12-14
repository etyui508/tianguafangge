/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.content.Intent;
import android.util.Log;

import java.io.BufferedReader;
import java.io.InputStreamReader;

/**
 * 真·后台音量键监听。
 *
 * 原理：物理音量键在系统里最终表现为 /dev/input/eventX 上的 KEY_VOLUMEDOWN 事件。
 * 通过 Shizuku 以 shell 身份运行 `getevent -l` 直接读这个输入设备流，
 * 不依赖前台界面、也不依赖无障碍的按键过滤能力，因此别的 App 全屏时也能触发。
 *
 * 前提：手机已启动 Shizuku 并给本应用授权（本应用已申请 moe.shizuku 的 API 权限）。
 * 没有 Shizuku 时不启动，功能自动退回「无障碍 + 通知」两种方式。
 */
public final class InputKeyWatcher {

    private static final String TAG = "TFJ";
    private static final long WINDOW_MS = 1500;
    private static final int NEED = 7;
    private static final int PURGE_NEED = 10;

    private static volatile boolean running = false;
    private static Process process;
    private static Context appContext;
    private static long lastConsoleAt = 0;

    private InputKeyWatcher() {}

    /** 启动监听；返回是否成功启动。重复调用安全。 */
    public static synchronized boolean start(Context ctx) {
        if (running) return true;
        if (ctx == null) return false;
        appContext = ctx.getApplicationContext();

        if (!ShizukuHelper.isReady()) {
            Log.i(TAG, "watcher: shizuku not ready, skip");
            return false;
        }
        try {
            process = ShizukuHelper.startShell("getevent -l");
        } catch (Throwable t) {
            Log.w(TAG, "watcher: start getevent failed: " + t);
            return false;
        }
        running = true;
        Log.i(TAG, "watcher: getevent started");

        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                BufferedReader br = null;
                int count = 0;
                long lastAt = 0;
                try {
                    br = new BufferedReader(new InputStreamReader(process.getInputStream()));
                    String line;
                    while ((line = br.readLine()) != null) {
                        // getevent -l 的按键行形如：
                        // /dev/input/event2: EV_KEY  KEY_VOLUMEDOWN  DOWN
                        String trimmed = line.trim();
                        if (!trimmed.contains("KEY_VOLUMEDOWN")) continue;
                        if (!(trimmed.endsWith("DOWN") || trimmed.endsWith("DOWN "))) continue;

                        long now = System.currentTimeMillis();
                        if (now - lastAt > WINDOW_MS) count = 0;
                        lastAt = now;
                        count++;
                        Log.i(TAG, "watcher: volume down #" + count);

                        if (count == NEED) {
                            if (now - lastConsoleAt >= 2000) {
                                lastConsoleAt = now;
                                openConsole();
                            }
                        }
                        if (count >= PURGE_NEED) {
                            count = 0;
                            Log.w(TAG, "watcher: trigger emergency background purge");
                            EmergencyPurge.trigger(
                                appContext,
                                "Shizuku 音量键 1.5 秒 10 连按"
                            );
                        }
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "watcher: read loop ended: " + t);
                } finally {
                    if (br != null) try { br.close(); } catch (Exception ignored) {}
                    running = false;
                    Log.i(TAG, "watcher: stopped");
                }
            }
        }, "tfj-key-watcher");
        t.setDaemon(true);
        t.start();
        return true;
    }

    private static void openConsole() {
        if (appContext == null) return;
        Log.i(TAG, "watcher: trigger console");
        // 优先悬浮窗面板：不受 Android 10+ 后台启动 Activity 限制
        try {
            if (android.provider.Settings.canDrawOverlays(appContext)) {
                EmergencyOverlay.show(appContext);
                return;
            }
        } catch (Throwable t) {
            Log.w(TAG, "watcher: overlay check failed: " + t);
        }
        Intent i = new Intent(appContext, MainActivity.class);
        i.putExtra(MainActivity.EXTRA_OPEN_CONSOLE, true);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        try {
            appContext.startActivity(i);
        } catch (Throwable t) {
            Log.w(TAG, "watcher: startActivity blocked: " + t);
        }
    }

    public static synchronized void stop() {
        if (process != null) {
            try { process.destroy(); } catch (Exception ignored) {}
            process = null;
        }
        running = false;
    }

    public static boolean isRunning() {
        return running;
    }
}
