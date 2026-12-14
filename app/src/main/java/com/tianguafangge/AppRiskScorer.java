/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

package com.tianguafangge;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Context-aware risk scoring for installed applications.
 *
 * Permission count alone is not a useful malware signal: camera, location,
 * contacts and storage are normal for many legitimate apps. High risk requires
 * dangerous combinations that are rarely justified by ordinary functionality.
 */
final class AppRiskScorer {

    private static final int LOW_RISK_MIN = 10;
    private static final int MEDIUM_RISK_MIN = 30;
    private static final int HIGH_RISK_MIN = 60;

    private static final Map<String, Integer> WEIGHTS;

    static {
        Map<String, Integer> weights = new HashMap<String, Integer>();
        weights.put("android.permission.READ_SMS", 14);
        weights.put("android.permission.RECEIVE_SMS", 16);
        weights.put("android.permission.SEND_SMS", 16);
        weights.put("android.permission.READ_CALL_LOG", 8);
        weights.put("android.permission.WRITE_CALL_LOG", 8);
        weights.put("android.permission.PROCESS_OUTGOING_CALLS", 7);
        weights.put("android.permission.CALL_PHONE", 5);
        weights.put("android.permission.READ_CONTACTS", 4);
        weights.put("android.permission.WRITE_CONTACTS", 5);
        weights.put("android.permission.RECORD_AUDIO", 3);
        weights.put("android.permission.CAMERA", 3);
        weights.put("android.permission.ACCESS_FINE_LOCATION", 3);
        weights.put("android.permission.ACCESS_COARSE_LOCATION", 1);
        weights.put("android.permission.READ_PHONE_STATE", 2);
        weights.put("android.permission.READ_PHONE_NUMBERS", 2);
        weights.put("android.permission.SYSTEM_ALERT_WINDOW", 10);
        weights.put("android.permission.REQUEST_INSTALL_PACKAGES", 8);
        weights.put("android.permission.WRITE_SECURE_SETTINGS", 22);
        weights.put("android.permission.MANAGE_EXTERNAL_STORAGE", 4);
        weights.put("android.permission.GET_ACCOUNTS", 2);
        weights.put("android.permission.USE_CREDENTIALS", 2);
        WEIGHTS = Collections.unmodifiableMap(weights);
    }

    private AppRiskScorer() {}

    static final class Result {
        int score;
        String level;
        final List<String> reasons = new ArrayList<String>();
    }

    static Result evaluate(
        List<String> grantedPermissions,
        List<String> declaredPermissions,
        boolean debuggable,
        boolean systemApp,
        boolean accessibilityEnabled
    ) {
        Result result = new Result();
        if (systemApp) {
            result.level = "系统组件";
            return result;
        }

        Set<String> granted = normalize(grantedPermissions);
        Set<String> declared = normalize(declaredPermissions);
        int base = 0;
        for (String permission : granted) {
            Integer weight = WEIGHTS.get(permission);
            if (weight != null) base += weight;
        }
        result.score = Math.min(45, base);

        boolean internet = declared.contains("android.permission.INTERNET")
            || granted.contains("android.permission.INTERNET");
        boolean readsMessages = has(granted,
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS"
        );
        boolean sendsMessages = granted.contains("android.permission.SEND_SMS");
        boolean readsCallMetadata = has(granted,
            "android.permission.READ_CALL_LOG",
            "android.permission.PROCESS_OUTGOING_CALLS"
        );
        boolean overlay = granted.contains("android.permission.SYSTEM_ALERT_WINDOW");
        boolean installsPackages = granted.contains(
            "android.permission.REQUEST_INSTALL_PACKAGES"
        );
        boolean secureSettings = granted.contains(
            "android.permission.WRITE_SECURE_SETTINGS"
        );

        if (internet && readsMessages && (sendsMessages || readsCallMetadata)) {
            result.score += 35;
            result.reasons.add("短信/通话敏感数据与联网权限形成监控或外传组合");
        } else if (readsMessages && sendsMessages) {
            result.score += 24;
            result.reasons.add("同时具备读取、接收和发送短信能力");
        }

        if (accessibilityEnabled && (installsPackages || secureSettings)) {
            result.score += 32;
            result.reasons.add("已启用无障碍服务，并具备安装应用或修改安全设置能力");
        } else if (accessibilityEnabled && overlay) {
            result.score += 18;
            result.reasons.add("已启用无障碍服务并具备悬浮窗能力");
        }

        if (overlay && installsPackages) {
            result.score += 14;
            result.reasons.add("可通过悬浮窗诱导操作并安装其他应用");
        }

        if (debuggable) {
            result.score += 12;
            result.reasons.add("APK 为可调试构建");
        }

        result.score = Math.max(0, Math.min(100, result.score));
        result.level = level(result.score);
        if (result.score >= LOW_RISK_MIN && result.reasons.isEmpty()) {
            result.reasons.add("已授予多项敏感权限，需要结合应用用途判断");
        }
        return result;
    }

    static boolean isRiskVisible(int score) {
        // Low-risk permission sets are common and intentionally kept out of
        // the main result list to avoid turning ordinary apps into noise.
        return score >= MEDIUM_RISK_MIN;
    }

    static String level(int score) {
        if (score >= HIGH_RISK_MIN) return "高风险";
        if (score >= MEDIUM_RISK_MIN) return "中风险";
        if (score >= LOW_RISK_MIN) return "低风险";
        return "安全";
    }

    private static Set<String> normalize(List<String> values) {
        Set<String> output = new HashSet<String>();
        if (values == null) return output;
        for (String value : values) {
            if (value != null && !value.trim().isEmpty()) {
                output.add(value.trim());
            }
        }
        return output;
    }

    private static boolean has(Set<String> values, String... candidates) {
        for (String candidate : candidates) {
            if (values.contains(candidate)) return true;
        }
        return false;
    }
}
