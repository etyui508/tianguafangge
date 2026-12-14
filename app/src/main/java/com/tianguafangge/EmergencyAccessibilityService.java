/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.Log;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityEvent;

/**
 * 无障碍救机服务。
 *
 * 核心能力：通过「按键事件过滤」权限（canRequestFilterKeyEvents），
 * 系统会把所有硬件按键事件先送到本服务，因此在任意界面（包括后台、锁屏内、
 * 别的 App 全屏时）都能收到音量键，实现「连续按 7 次音量下键」唤起救机控制台。
 *
 * 边界：
 * - 只统计音量下键，不吞掉按键（返回 false），用户调音量照常生效。
 * - 不读取、不上传任何界面内容。
 * - 需要用户在系统设置里手动开启本无障碍服务，一次即可。
 */
public class EmergencyAccessibilityService extends AccessibilityService {

    public static final String CHANNEL_ID = "guard";
    private static final String TAG = "TFJ";

    /** 触发窗口：1.5 秒内连按 7 次音量下键。 */
    private static final long WINDOW_MS = 1500;
    private static final int TRIGGER_COUNT = 7;
    private static final int PURGE_COUNT = 10;

    private int volDownCount = 0;
    private long lastVolDownAt = 0;
    private long lastConsoleAt = 0;

    @Override
    public void onServiceConnected() {
        super.onServiceConnected();

        // 基于系统已解析的配置（XML 里的 capabilities 只读，不能被新建对象覆盖）
        AccessibilityServiceInfo info = getServiceInfo();
        if (info == null) {
            info = new AccessibilityServiceInfo();
        }
        info.eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED;
        info.feedbackType = AccessibilityServiceInfo.FEEDBACK_GENERIC;
        info.notificationTimeout = 100;
        // 关键：请求过滤按键事件，系统才会把音量键送到本服务的 onKeyEvent
        info.flags |= AccessibilityServiceInfo.FLAG_REQUEST_FILTER_KEY_EVENTS;
        setServiceInfo(info);

        AccessibilityServiceInfo cur = getServiceInfo();
        boolean keyFilter = cur != null
                && (cur.flags & AccessibilityServiceInfo.FLAG_REQUEST_FILTER_KEY_EVENTS) != 0;
        int caps = cur != null ? cur.getCapabilities() : 0;
        Log.i(TAG, "accessibility connected, filterKeyEvents=" + keyFilter + " caps=" + caps);

        // 无障碍已开启就顺带把后台守护进程拉起来，省得用户再手动点一次「启动后台实时监控」
        try {
            Intent gi = new Intent(this, GuardService.class);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(gi);
            } else {
                startService(gi);
            }
        } catch (Exception e) {
            Log.w(TAG, "start GuardService failed: " + e);
        }

        // 第二重保险：用 Shizuku 直接读 /dev/input 的按键流（真后台按键）
        InputKeyWatcher.start(this);

        postActiveNotification(keyFilter);
    }

    private void postActiveNotification(boolean keyFilter) {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(CHANNEL_ID, "无障碍救机", NotificationManager.IMPORTANCE_LOW);
            nm.createNotificationChannel(ch);
        }

        Intent i = new Intent(this, MainActivity.class);
        i.putExtra(MainActivity.EXTRA_OPEN_CONSOLE, true);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(this, 0, i, PendingIntent.FLAG_IMMUTABLE);

        Notification.Builder b;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            b = new Notification.Builder(this, CHANNEL_ID);
        } else {
            b = new Notification.Builder(this);
        }
        b.setContentTitle("甜瓜防护助手 · 救机已就绪")
                .setContentText(keyFilter
                        ? "任意界面 7 连按调出控制台，10 连按紧急清后台"
                        : "按键过滤未生效，点此通知调出控制台")
                .setSmallIcon(android.R.drawable.ic_dialog_alert)
                .setContentIntent(pi)
                .setOngoing(true);
        nm.notify(2001, b.build());
    }

    /**
     * 全局按键回调。只有在 canRequestFilterKeyEvents 生效时才会被系统调用。
     * 本方法不消费按键（返回 false），音量调节行为保持不变。
     */
    @Override
    protected boolean onKeyEvent(KeyEvent event) {
        if (event.getKeyCode() != KeyEvent.KEYCODE_VOLUME_DOWN) {
            return false;
        }
        if (event.getAction() != KeyEvent.ACTION_DOWN) {
            return false;
        }
        // 长按产生的重复事件不计入
        if (event.getRepeatCount() > 0) {
            return false;
        }

        long now = System.currentTimeMillis();
        if (now - lastVolDownAt > WINDOW_MS) {
            volDownCount = 0;
        }
        lastVolDownAt = now;
        volDownCount++;
        Log.i(TAG, "volume down #" + volDownCount);

        if (volDownCount == TRIGGER_COUNT && now - lastConsoleAt >= 2000) {
            lastConsoleAt = now;
            openConsole();
        }
        if (volDownCount >= PURGE_COUNT) {
            volDownCount = 0;
            Log.w(TAG, "trigger emergency background purge");
            EmergencyPurge.trigger(this, "无障碍音量键 1.5 秒 10 连按");
        }
        return false;
    }

    /** 从后台 / 其他界面唤起救机控制台。 */
    public void openConsole() {
        Log.i(TAG, "trigger emergency console");
        // 优先悬浮窗：Android 10+ 会拦截后台启动 Activity，悬浮窗不受影响
        try {
            if (Settings.canDrawOverlays(this)) {
                EmergencyOverlay.show(this);
                return;
            }
        } catch (Throwable t) {
            Log.w(TAG, "overlay check failed: " + t);
        }
        Intent i = new Intent(this, MainActivity.class);
        i.putExtra(MainActivity.EXTRA_OPEN_CONSOLE, true);
        i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        try {
            startActivity(i);
        } catch (Exception e) {
            Log.e(TAG, "openConsole failed: " + e);
        }
    }

    @Override
    public void onAccessibilityEvent(AccessibilityEvent event) {
        // 不读取、不上传任何界面内容。
    }

    @Override
    public void onInterrupt() {
    }

    /** 判断本应用无障碍服务是否已在系统设置中启用。 */
    public static boolean isEnabled(Context ctx) {
        String enabled = Settings.Secure.getString(
                ctx.getContentResolver(), Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
        if (TextUtils.isEmpty(enabled)) return false;
        String self = ctx.getPackageName();
        for (String part : enabled.split(":")) {
            if (part.contains(self)) return true;
        }
        return false;
    }
}
