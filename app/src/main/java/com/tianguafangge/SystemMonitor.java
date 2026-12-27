/* SPDX-License-Identifier: MIT */

package com.tianguafangge;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.provider.Settings;

import java.io.BufferedReader;
import java.io.FileReader;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 系统监控面板的数据采集。
 * 内存信息读 /proc/meminfo；进程排行通过特权通道执行 ps；
 * 没有特权时只展示内存，不假装能拿到全量进程。
 */
public final class SystemMonitor {

    private SystemMonitor() {}

    /** 生成监控报告文本。 */
    public static String buildReport(Context ctx) {
        StringBuilder sb = new StringBuilder();

        sb.append("【提权通道】").append(PrivilegedExecutor.currentMode()).append("\n\n");

        sb.append("【内存】\n");
        sb.append(readMemInfo());
        sb.append("\n");

        sb.append("【占用最高的后台进程】\n");
        PrivilegedExecutor.Result r = PrivilegedExecutor.run(
                "ps -A -o PID,NAME,RSS --sort=-rss 2>/dev/null | head -n 12");
        if (r.success) {
            sb.append(r.output);
        } else {
            sb.append("需要 Shizuku 或 root 才能读取全量进程列表。\n");
            sb.append("（当前 ").append(r.mode).append("）\n");
        }

        return sb.toString();
    }

    private static String readMemInfo() {
        StringBuilder sb = new StringBuilder();
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/meminfo"));
            String line;
            int count = 0;
            while ((line = br.readLine()) != null && count < 4) {
                sb.append(line).append("\n");
                count++;
            }
        } catch (Exception e) {
            sb.append("读取失败：").append(e.getMessage()).append("\n");
        } finally {
            if (br != null) {
                try { br.close(); } catch (Exception ignored) {}
            }
        }
        return sb.toString();
    }

    /** 清理后台进程。 */
    public static PrivilegedExecutor.Result clearBackground() {
        return PrivilegedExecutor.run("am kill-all");
    }

    /**
     * Aggressive emergency purge. am kill-all removes normal background
     * processes; the shell loop kills cached/service user-app processes while
     * preserving the app, Shizuku/Stellar, keepers and root-manager daemons.
     */
    public static PrivilegedExecutor.Result purgeBackground(Context context) {
        String protectedUids = protectedUids(context);
        String command =
            "am kill-all >/dev/null 2>&1; "
            + "protected='" + protectedUids + "'; "
            + "for pass in 1 2; do "
            + "ps -A -o PID,UID,NAME 2>/dev/null | while read pid uid name; do "
            + "case \"$pid:$uid\" in *[!0-9:]*|'') continue;; esac; "
            + "[ \"$uid\" -lt 10000 ] 2>/dev/null && continue; "
            + "case \" $protected \" in *\" $uid \"*) continue;; esac; "
            + "lower=$(printf '%s' \"$name\" | tr 'A-Z' 'a-z'); "
            + "case \"$lower\" in "
            + "*magisk*|*zygisk*|*ksud*|*apd*|*riru*|*lspd*|*lsposed*|*shamiko*|"
            + "*shizuku*|*stellar*|*tianguafangge*|*mt.plus*|*mtmanager*|*apatch*|"
            + "*kernelsu*|*mmrl*|*termex*) continue;; esac; "
            + "kill -9 \"$pid\" 2>/dev/null; "
            + "done; sleep 0.2; done; echo PURGE_DONE";
        return PrivilegedExecutor.run(command, 12000L);
    }

    private static String protectedUids(Context context) {
        StringBuilder result = new StringBuilder();
        Set<Integer> uids = new LinkedHashSet<Integer>();
        uids.add(android.os.Process.myUid());
        String[] packages = {
            "com.tianguafangge",
            "com.tianguafangge.adbkeeper",
            "moe.shizuku.privileged.api",
            "roro.stellar.manager",
            "com.topjohnwu.magisk",
            "io.github.vvb2060.magisk",
            "io.github.huskydg.magisk",
            "com.rifsxd.ksunext",
            "me.weishu.kernelsu",
            "com.dergoogler.mmrl",
            "com.dergoogler.mmrl.wx",
            "org.lsposed.manager",
            "bin.mt.plus",
            "bin.mt.plus.canary",
            "bin.mt.termex",
            "me.bmax.apatch"
        };
        for (String packageName : packages) {
            try {
                uids.add(context.getPackageManager().getPackageUid(packageName, 0));
            } catch (Throwable ignored) {
            }
        }
        PackageManager pm = context.getPackageManager();
        try {
            List<ApplicationInfo> applications = pm.getInstalledApplications(0);
            for (ApplicationInfo application : applications) {
                if ((application.flags & (
                    ApplicationInfo.FLAG_SYSTEM
                        | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP
                )) != 0) {
                    uids.add(application.uid);
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            Intent home = new Intent(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_HOME);
            ResolveInfo resolved = pm.resolveActivity(
                home,
                PackageManager.MATCH_DEFAULT_ONLY
            );
            if (resolved != null && resolved.activityInfo != null) {
                uids.add(resolved.activityInfo.applicationInfo.uid);
            }
        } catch (Throwable ignored) {
        }
        try {
            String ime = Settings.Secure.getString(
                context.getContentResolver(),
                Settings.Secure.DEFAULT_INPUT_METHOD
            );
            if (ime != null && ime.contains("/")) {
                String packageName = ime.substring(0, ime.indexOf('/'));
                uids.add(pm.getPackageUid(packageName, 0));
            }
        } catch (Throwable ignored) {
        }
        for (String uid : hiddenManagerUids().split(" ")) {
            if (uid.isEmpty()) continue;
            try {
                uids.add(Integer.valueOf(uid));
            } catch (NumberFormatException ignored) {
            }
        }
        for (Integer uid : uids) {
            if (result.length() > 0) result.append(' ');
            result.append(uid);
        }
        return result.toString();
    }

    private static volatile String cachedHiddenUids = "";
    private static volatile long cachedHiddenAt;

    /**
     * A hidden Magisk Manager has a random package name, so the static list
     * misses it. Its config still contains su_multiuser_mode, or it keeps
     * databases/magisk.db. The uid of that data directory is protected.
     */
    private static String hiddenManagerUids() {
        long now = System.currentTimeMillis();
        if (now - cachedHiddenAt < 60000L) return cachedHiddenUids;
        cachedHiddenAt = now;
        if (!RootShell.hasRootGranted()) {
            cachedHiddenUids = "";
            return "";
        }
        String output = RootShell.execRoot(
            "tianguafangge-internal; "
                + "for f in /data/user/0/*/shared_prefs/config.xml "
                + "/data/user/0/*/databases/magisk.db; do "
                + "[ -f \"$f\" ] || continue; "
                + "case \"$f\" in *.xml) "
                + "grep -q su_multiuser_mode \"$f\" || continue;; esac; "
                + "dir=$(dirname \"$(dirname \"$f\")\"); "
                + "stat -c %u \"$dir\" 2>/dev/null; "
                + "done"
        );
        StringBuilder uids = new StringBuilder();
        if (output != null) {
            for (String line : output.split("\n")) {
                String trimmed = line.trim();
                if (!trimmed.matches("[0-9]{4,8}")) continue;
                try {
                    if (Integer.parseInt(trimmed) < 10000) continue;
                } catch (NumberFormatException ignored) {
                    continue;
                }
                if (uids.indexOf(trimmed) >= 0) continue;
                if (uids.length() > 0) uids.append(' ');
                uids.append(trimmed);
            }
        }
        cachedHiddenUids = uids.toString();
        return cachedHiddenUids;
    }
}
