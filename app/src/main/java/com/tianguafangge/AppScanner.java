/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.provider.Settings;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 已安装应用静态扫描器。
 * 只做本地静态评估：调试标志、高危权限、系统/第三方分类与风险等级，
 * 不联网、不上传包名以外的任何信息。
 */
public final class AppScanner {

    private AppScanner() {}

    /** 单个应用的扫描结果。 */
    public static class AppInfo {
        public String packageName;
        public String label;
        public boolean systemApp;
        public boolean debuggable;
        public List<String> dangerousPerms = new ArrayList<String>();
        public List<String> requestedDangerousPerms = new ArrayList<String>();
        public List<String> riskReasons = new ArrayList<String>();
        public int score;
        public String level;
        public boolean enabled;

        public String shortPerms() {
            if (dangerousPerms.isEmpty()) return "无高危权限";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < dangerousPerms.size(); i++) {
                String p = dangerousPerms.get(i);
                int idx = p.lastIndexOf('.');
                sb.append(idx >= 0 ? p.substring(idx + 1) : p);
                if (i != dangerousPerms.size() - 1) sb.append(", ");
            }
            return sb.toString();
        }

        public String shortRiskReasons() {
            if (riskReasons.isEmpty()) return "无危险权限组合";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < riskReasons.size(); i++) {
                if (i > 0) sb.append("；");
                sb.append(riskReasons.get(i));
            }
            return sb.toString();
        }
    }

    /** 扫描全部已安装应用。 */
    public static List<AppInfo> scanAll(Context ctx) {
        List<AppInfo> result = new ArrayList<AppInfo>();
        PackageManager pm = ctx.getPackageManager();
        Set<String> enabledAccessibility = enabledAccessibilityPackages(ctx);
        List<PackageInfo> packages;
        try {
            packages = pm.getInstalledPackages(
                PackageManager.GET_PERMISSIONS | PackageManager.GET_SERVICES
            );
        } catch (Exception e) {
            return result;
        }
        if (packages == null) return result;

        for (PackageInfo pkg : packages) {
            ApplicationInfo ai = pkg.applicationInfo;
            if (ai == null) continue;

            AppInfo info = new AppInfo();
            info.packageName = pkg.packageName;
            try {
                info.label = ai.loadLabel(pm).toString();
            } catch (Exception e) {
                info.label = pkg.packageName;
            }
            info.systemApp = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            info.debuggable = (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            info.enabled = ai.enabled;

            List<String> declaredPermissions = new ArrayList<String>();
            List<String> grantedPermissions = new ArrayList<String>();
            if (pkg.requestedPermissions != null) {
                for (int i = 0; i < pkg.requestedPermissions.length; i++) {
                    String perm = pkg.requestedPermissions[i];
                    if (perm == null || perm.isEmpty()) continue;
                    declaredPermissions.add(perm);
                    boolean granted = requestedPermissionGranted(pkg, i);
                    if (granted) grantedPermissions.add(perm);
                    if (VirusRules.isDangerousPermission(perm)) {
                        info.requestedDangerousPerms.add(perm);
                        if (granted) info.dangerousPerms.add(perm);
                    }
                }
            }
            AppRiskScorer.Result risk = AppRiskScorer.evaluate(
                grantedPermissions,
                declaredPermissions,
                info.debuggable,
                info.systemApp,
                enabledAccessibility.contains(info.packageName)
            );
            info.score = risk.score;
            info.level = risk.level;
            info.riskReasons.addAll(risk.reasons);
            result.add(info);
        }
        return result;
    }

    /** 只取第三方应用（紧急救机控制台默认使用）。 */
    public static List<AppInfo> thirdPartyOnly(List<AppInfo> all) {
        List<AppInfo> out = new ArrayList<AppInfo>();
        for (AppInfo info : all) {
            if (!info.systemApp) out.add(info);
        }
        return out;
    }

    /** 只取存在风险（score>0）的应用，用于扫描结果汇总。 */
    public static List<AppInfo> riskyOnly(List<AppInfo> all) {
        List<AppInfo> out = new ArrayList<AppInfo>();
        for (AppInfo info : all) {
            if (!info.systemApp && AppRiskScorer.isRiskVisible(info.score)) {
                out.add(info);
            }
        }
        return out;
    }

    private static boolean requestedPermissionGranted(PackageInfo pkg, int index) {
        int[] flags = pkg.requestedPermissionsFlags;
        return flags != null
            && index >= 0
            && index < flags.length
            && (flags[index] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
    }

    private static Set<String> enabledAccessibilityPackages(Context context) {
        Set<String> packages = new HashSet<String>();
        try {
            String enabled = Settings.Secure.getString(
                context.getContentResolver(),
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            );
            if (enabled == null || enabled.isEmpty()) return packages;
            String[] components = enabled.split(":");
            for (String component : components) {
                int separator = component.indexOf('/');
                if (separator > 0) {
                    packages.add(component.substring(0, separator));
                }
            }
        } catch (Throwable ignored) {
        }
        return packages;
    }
}
