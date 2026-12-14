/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;

/**
 * Applies permissions that normally require user interaction through Stellar,
 * Shizuku, or root. Existing accessibility services are preserved.
 */
public final class PrivilegedPermissionSetup {

    private static final String PREFS = "privileged_permission_setup";
    private static final String PREF_MANAGE_STORAGE = "manage_storage_applied";

    private PrivilegedPermissionSetup() {}

    public static PrivilegedExecutor.Result apply(Context context) {
        if (!PrivilegedExecutor.canExecute()) {
            return new PrivilegedExecutor.Result(
                false,
                PrivilegedExecutor.MODE_NONE,
                "[DENIED] 未检测到可用的 Stellar、Shizuku 或 root"
            );
        }

        String packageName = context.getPackageName();
        String component = packageName
            + "/com.tianguafangge.EmergencyAccessibilityService";
        String command =
            "current=$(settings get secure enabled_accessibility_services 2>/dev/null); "
                + "if [ -z \"$current\" ] || [ \"$current\" = \"null\" ]; then "
                + "current='" + component + "'; "
                + "else case \":$current:\" in "
                + "*:" + component + ":*) ;; "
                + "*) current=\"$current:" + component + "\" ;; esac; fi; "
                + "settings put secure enabled_accessibility_services \"$current\"; "
                + "settings put secure accessibility_enabled 1; "
                + "appops set --uid " + packageName
                + " SYSTEM_ALERT_WINDOW allow 2>/dev/null "
                + "|| cmd appops set --uid " + packageName
                + " SYSTEM_ALERT_WINDOW allow 2>/dev/null || true; "
                + "appops set --uid " + packageName
                + " GET_USAGE_STATS allow 2>/dev/null "
                + "|| cmd appops set --uid " + packageName
                + " GET_USAGE_STATS allow 2>/dev/null || true; "
                + "pm grant " + packageName
                + " android.permission.POST_NOTIFICATIONS 2>/dev/null || true; "
                + "pm grant " + packageName
                + " android.permission.READ_EXTERNAL_STORAGE 2>/dev/null || true; "
                + "pm grant " + packageName
                + " android.permission.WRITE_EXTERNAL_STORAGE 2>/dev/null || true; "
                + "echo DONE";
        PrivilegedExecutor.Result safeResult = PrivilegedExecutor.run(command);
        if (safeResult.success) applyManageStorageOnce(context);
        return safeResult;
    }

    private static void applyManageStorageOnce(Context context) {
        if (context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(PREF_MANAGE_STORAGE, false)) {
            return;
        }
        String packageName = context.getPackageName();
        PrivilegedExecutor.Result current = PrivilegedExecutor.run(
            "appops get --uid " + packageName + " MANAGE_EXTERNAL_STORAGE 2>/dev/null"
        );
        if (current.output != null && current.output.contains("allow")) {
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(PREF_MANAGE_STORAGE, true)
                .apply();
            return;
        }

        scheduleReopen(context);
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(PREF_MANAGE_STORAGE, true)
            .apply();
        PrivilegedExecutor.run(
            "appops set --uid " + packageName + " MANAGE_EXTERNAL_STORAGE allow 2>/dev/null "
                + "|| appops set " + packageName + " MANAGE_EXTERNAL_STORAGE allow 2>/dev/null "
                + "|| cmd appops set --uid " + packageName
                + " MANAGE_EXTERNAL_STORAGE allow 2>/dev/null || true"
        );
    }

    private static void scheduleReopen(Context context) {
        try {
            Intent intent = new Intent(context, MainActivity.class);
            intent.addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_CLEAR_TOP
                    | Intent.FLAG_ACTIVITY_SINGLE_TOP
            );
            int flags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (android.os.Build.VERSION.SDK_INT >= 23) {
                flags |= PendingIntent.FLAG_IMMUTABLE;
            }
            PendingIntent pending = PendingIntent.getActivity(context, 7301, intent, flags);
            AlarmManager alarm =
                (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
            if (alarm != null) {
                alarm.set(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    SystemClock.elapsedRealtime() + 3500L,
                    pending
                );
            }
        } catch (Throwable ignored) {
        }
    }
}
